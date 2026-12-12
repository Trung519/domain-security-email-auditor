import tls from 'node:tls';
import net from 'node:net';
import { resolveVerifiedPublicIps } from '../http.js';

/**
 * Parses X.509 certificate metadata, SAN list, chain length, expiry countdown, and hostname match.
 */
export function parsePeerCertificate(cert, hostname, authorized, authorizationError) {
    if (!cert || typeof cert !== 'object' || Object.keys(cert).length === 0) {
        return {
            hasCertificate: false,
            authorized: false,
            authorizationError: authorizationError || 'No peer certificate presented',
            hostnameMatchesCert: false,
            subjectCN: null,
            issuerCN: null,
            issuerOrg: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            isExpired: true,
            expiringSoon: true,
            sanCount: 0,
            sanSample: [],
            serialNumber: null,
            fingerprint256: null,
            chainLength: 0,
        };
    }

    const subjectCN = cert.subject?.CN || null;
    const issuerCN = cert.issuer?.CN || null;
    const issuerOrg = cert.issuer?.O || null;
    const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
    const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;

    let daysRemaining = null;
    let isExpired = false;
    let expiringSoon = false;
    if (validTo) {
        const diffMs = new Date(validTo).getTime() - Date.now();
        daysRemaining = Math.floor(diffMs / (1000 * 60 * 60 * 24));
        isExpired = diffMs <= 0;
        expiringSoon = daysRemaining <= 30;
    }

    const sanRaw = typeof cert.subjectaltname === 'string' ? cert.subjectaltname : '';
    const sans = sanRaw
        ? sanRaw.split(',').map((s) => s.trim().replace(/^DNS:/i, '')).filter(Boolean)
        : [];

    let hostnameMatchesCert = false;
    try {
        hostnameMatchesCert = tls.checkServerIdentity(hostname, cert) === undefined;
    } catch {
        hostnameMatchesCert = false;
    }

    // Walk issuerCertificate chain safely with cycle detection
    let chainLength = 0;
    const seenFingerprints = new Set();
    let cursor = cert;
    while (cursor && cursor.fingerprint256 && !seenFingerprints.has(cursor.fingerprint256) && chainLength < 10) {
        seenFingerprints.add(cursor.fingerprint256);
        chainLength += 1;
        cursor = cursor.issuerCertificate && cursor.issuerCertificate !== cursor
            ? cursor.issuerCertificate
            : null;
    }

    return {
        hasCertificate: true,
        authorized: Boolean(authorized),
        authorizationError: authorizationError ? String(authorizationError) : null,
        hostnameMatchesCert,
        subjectCN,
        issuerCN,
        issuerOrg,
        validFrom,
        validTo,
        daysRemaining,
        isExpired,
        expiringSoon,
        sanCount: sans.length,
        sanSample: sans.slice(0, 12),
        serialNumber: cert.serialNumber || null,
        fingerprint256: cert.fingerprint256 || null,
        chainLength,
    };
}

/**
 * Opens a direct TLS socket on port 443 (or custom port) against a verified public IP to inspect the cert & cipher.
 */
export async function probeTlsCertificate(target, options = {}) {
    const {
        timeoutMs = 10000,
        allowPrivateHosts = false,
    } = options;

    const hostname = target.domain;
    const port = target.port || 443;
    const startedAt = Date.now();

    let connectHost;
    try {
        const ips = await resolveVerifiedPublicIps(hostname, allowPrivateHosts);
        connectHost = ips[0];
    } catch (err) {
        return {
            checked: true,
            connected: false,
            valid: false,
            protocol: null,
            cipherName: null,
            alpnProtocol: null,
            latencyMs: Date.now() - startedAt,
            error: err.message,
            ...parsePeerCertificate(null, hostname, false, err.message),
        };
    }

    return new Promise((resolve) => {
        let settled = false;
        const finish = (payload) => {
            if (settled) return;
            settled = true;
            resolve(payload);
        };

        const socket = tls.connect({
            host: connectHost,
            port,
            servername: net.isIP(hostname) === 0 ? hostname : undefined,
            rejectUnauthorized: false,
            ALPNProtocols: ['h2', 'http/1.1'],
        });

        const timer = setTimeout(() => {
            socket.destroy();
            finish({
                checked: true,
                connected: false,
                valid: false,
                protocol: null,
                cipherName: null,
                alpnProtocol: null,
                latencyMs: Date.now() - startedAt,
                error: `TLS handshake timeout after ${timeoutMs}ms`,
                ...parsePeerCertificate(null, hostname, false, 'TLS timeout'),
            });
        }, timeoutMs);

        socket.once('secureConnect', () => {
            clearTimeout(timer);
            try {
                const protocol = socket.getProtocol() || null;
                const cipher = socket.getCipher() || {};
                const peerCert = socket.getPeerCertificate(true);
                const parsedCert = parsePeerCertificate(
                    peerCert,
                    hostname,
                    socket.authorized,
                    socket.authorizationError,
                );
                const valid = parsedCert.hasCertificate
                    && parsedCert.authorized
                    && parsedCert.hostnameMatchesCert
                    && !parsedCert.isExpired;

                finish({
                    checked: true,
                    connected: true,
                    valid,
                    protocol,
                    cipherName: cipher.standardName || cipher.name || null,
                    alpnProtocol: socket.alpnProtocol || null,
                    latencyMs: Date.now() - startedAt,
                    error: null,
                    ...parsedCert,
                });
            } catch (err) {
                finish({
                    checked: true,
                    connected: false,
                    valid: false,
                    protocol: null,
                    cipherName: null,
                    alpnProtocol: null,
                    latencyMs: Date.now() - startedAt,
                    error: err.message,
                    ...parsePeerCertificate(null, hostname, false, err.message),
                });
            } finally {
                socket.destroy();
            }
        });

        socket.once('error', (err) => {
            clearTimeout(timer);
            socket.destroy();
            finish({
                checked: true,
                connected: false,
                valid: false,
                protocol: null,
                cipherName: null,
                alpnProtocol: null,
                latencyMs: Date.now() - startedAt,
                error: err.message,
                ...parsePeerCertificate(null, hostname, false, err.message),
            });
        });
    });
}
