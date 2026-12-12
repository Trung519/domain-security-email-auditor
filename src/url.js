import net from 'node:net';

const PRIVATE_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata.google.internal',
]);

// Common multi-label public suffixes where the registrable apex domain is 3 labels (e.g. bbc.co.uk)
const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
    'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
    'com.br', 'net.br', 'org.br', 'gov.br',
    'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
    'com.sg', 'net.sg', 'org.sg', 'edu.sg', 'gov.sg',
    'com.vn', 'net.vn', 'org.vn', 'edu.vn', 'gov.vn',
    'co.kr', 'or.kr', 'ne.kr', 'go.kr',
    'co.nz', 'net.nz', 'org.nz', 'govt.nz',
    'co.za', 'org.za', 'gov.za',
    'com.mx', 'org.mx', 'gob.mx',
    'com.tw', 'org.tw', 'net.tw', 'edu.tw', 'gov.tw',
    'com.hk', 'org.hk', 'net.hk', 'edu.hk', 'gov.hk',
    'com.tr', 'org.tr', 'net.tr', 'gov.tr',
    'co.id', 'or.id', 'go.id', 'ac.id',
    'com.my', 'net.my', 'org.my', 'gov.my',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn',
    'eu.org', 'github.io', 'pages.dev', 'workers.dev', 'vercel.app', 'herokuapp.com',
]);

/**
 * Checks whether an IPv4 or IPv6 address belongs to loopback, private, link-local, or reserved space.
 */
export function isPrivateIp(ip) {
    if (!ip || typeof ip !== 'string') return true;
    const clean = ip.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();

    if (clean === '::1' || clean === '::') return true;
    if (clean.startsWith('::ffff:')) {
        return isPrivateIp(clean.slice(7));
    }

    const version = net.isIP(clean);
    if (version === 4) {
        const parts = clean.split('.').map(Number);
        if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
            return true;
        }
        const [a, b] = parts;
        if (a === 0) return true; // 0.0.0.0/8
        if (a === 10) return true; // 10.0.0.0/8
        if (a === 127) return true; // 127.0.0.0/8 loopback
        if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
        if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
        if (a === 192 && b === 168) return true; // 192.168.0.0/16
        if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
        if (a >= 224) return true; // Multicast & reserved
        return false;
    }

    if (version === 6) {
        if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // fc00::/7 ULA
        if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) {
            return true; // fe80::/10 link-local
        }
        if (clean.startsWith('ff')) return true; // Multicast
        return false;
    }

    return true;
}

/**
 * Checks whether a hostname is clearly internal or private before DNS resolution.
 */
export function isBlockedHostname(hostname) {
    const host = (hostname || '').trim().toLowerCase().replace(/\.$/, '');
    if (!host) return true;
    if (PRIVATE_HOSTNAMES.has(host)) return true;
    if (host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.localhost')) {
        return true;
    }
    if (net.isIP(host) !== 0) {
        return isPrivateIp(host);
    }
    if (!host.includes('.')) {
        return true;
    }
    return false;
}

/**
 * Extracts the likely registrable apex domain from a hostname (e.g., app.bbc.co.uk -> bbc.co.uk).
 */
export function getApexDomain(hostname) {
    const clean = (hostname || '').trim().toLowerCase().replace(/\.$/, '');
    if (!clean || net.isIP(clean) !== 0) return clean;
    const parts = clean.split('.').filter(Boolean);
    if (parts.length <= 2) return clean;

    const lastTwo = parts.slice(-2).join('.');
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
        return parts.slice(-3).join('.');
    }
    return lastTwo;
}

/**
 * Normalizes a domain, email domain, or URL into a canonical security audit target.
 * Returns null if the target is invalid, non-HTTP(S), or private/internal (unless allowPrivateHosts=true).
 */
export function normalizeTarget(rawEntry, { allowPrivateHosts = false } = {}) {
    let raw = typeof rawEntry === 'string'
        ? rawEntry.trim()
        : (rawEntry && typeof rawEntry.url === 'string' ? rawEntry.url.trim() : '');

    if (!raw) return null;

    // Support bare email address inputs like security@stripe.com -> stripe.com
    if (!raw.includes('://') && !raw.includes('/') && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(raw)) {
        raw = raw.split('@')[1];
    }

    const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    let parsed;
    try {
        parsed = new URL(withScheme);
    } catch {
        return null;
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return null;
    }

    if (!allowPrivateHosts && isBlockedHostname(parsed.hostname)) {
        return null;
    }

    parsed.hash = '';
    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
    const canonicalHost = hostname.startsWith('www.') ? hostname.slice(4) : hostname;
    const apexDomain = getApexDomain(hostname);
    const port = parsed.port ? Number(parsed.port) : 443;
    const origin = parsed.origin;
    const auditedUrl = parsed.pathname === '/' && !parsed.search ? `${origin}/` : parsed.toString();
    const httpProbeUrl = parsed.port
        ? `http://${hostname}:${parsed.port}/`
        : `http://${hostname}/`;

    return {
        inputRaw: raw,
        domain: hostname,
        canonicalDomain: canonicalHost,
        apexDomain,
        port,
        origin,
        auditedUrl,
        httpProbeUrl,
        dedupeKey: `${canonicalHost}${parsed.port ? `:${parsed.port}` : ''}`,
    };
}

/**
 * Merges and deduplicates `targets` and `startUrls` while preserving order and enforcing maxDomains.
 */
export function collectUniqueTargets(input = {}, { allowPrivateHosts = false } = {}) {
    const combined = [];
    if (Array.isArray(input.targets)) {
        combined.push(...input.targets);
    }
    if (Array.isArray(input.startUrls)) {
        combined.push(...input.startUrls);
    }

    const maxDomains = Number.isInteger(input.maxDomains) && input.maxDomains > 0
        ? input.maxDomains
        : 100;

    const seen = new Set();
    const validTargets = [];
    const rejectedInputs = [];

    for (const entry of combined) {
        const normalized = normalizeTarget(entry, { allowPrivateHosts });
        if (!normalized) {
            rejectedInputs.push(typeof entry === 'string' ? entry : JSON.stringify(entry));
            continue;
        }
        if (seen.has(normalized.dedupeKey)) {
            continue;
        }
        seen.add(normalized.dedupeKey);
        validTargets.push(normalized);
        if (validTargets.length >= maxDomains) {
            break;
        }
    }

    return {
        targets: validTargets,
        rejectedInputs,
        duplicatesSkipped: Math.max(0, combined.length - validTargets.length - rejectedInputs.length),
    };
}
