import dns from 'node:dns/promises';
import net from 'node:net';
import { isBlockedHostname, isPrivateIp } from './url.js';

const DEFAULT_MAX_BYTES = 512 * 1024; // 512 KB cap to keep 256MB container memory lean
const RETRYABLE_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Resolves a hostname and verifies all returned A/AAAA addresses are public (SSRF protection).
 */
export async function resolveVerifiedPublicIps(hostname, allowPrivateHosts = false) {
    const cleanHost = (hostname || '').replace(/^\[|\]$/g, '').trim().toLowerCase();
    if (!cleanHost) {
        throw new Error('Empty hostname');
    }

    if (allowPrivateHosts) {
        if (net.isIP(cleanHost) !== 0) return [cleanHost];
        const records = await dns.lookup(cleanHost, { all: true });
        return records.map((r) => r.address);
    }

    if (isBlockedHostname(cleanHost)) {
        throw new Error(`Blocked internal/private host: ${cleanHost}`);
    }

    if (net.isIP(cleanHost) !== 0) {
        if (isPrivateIp(cleanHost)) {
            throw new Error(`Blocked private IP: ${cleanHost}`);
        }
        return [cleanHost];
    }

    const records = await dns.lookup(cleanHost, { all: true });
    if (!records.length || records.some((r) => isPrivateIp(r.address))) {
        throw new Error(`Blocked non-public DNS resolution for ${cleanHost}`);
    }
    return records.map((r) => r.address);
}

/**
 * Verifies a URL's protocol, hostname, and resolved DNS IP are public before connecting.
 */
export async function assertSafeRemoteUrl(targetUrl, allowPrivateHosts = false) {
    const parsed = new URL(targetUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error(`Unsupported protocol: ${parsed.protocol}`);
    }
    return resolveVerifiedPublicIps(parsed.hostname, allowPrivateHosts);
}

/**
 * Reads a fetch Response body up to maxBytes without blowing container memory.
 */
async function readCappedText(response, maxBytes = DEFAULT_MAX_BYTES) {
    if (!response.body) return { text: '', bytes: 0, truncated: false };
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    let truncated = false;

    while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;

        if (total + value.byteLength > maxBytes) {
            const remaining = maxBytes - total;
            if (remaining > 0) {
                chunks.push(value.subarray(0, remaining));
                total += remaining;
            }
            truncated = true;
            try {
                await reader.cancel();
            } catch {
                // ignore stream cancel errors
            }
            break;
        }
        chunks.push(value);
        total += value.byteLength;
    }

    const buffer = Buffer.concat(chunks);
    return {
        text: buffer.toString('utf8'),
        bytes: total,
        truncated,
    };
}

/**
 * Performs an HTTP GET with SSRF protection, bounded redirects, Set-Cookie capture, timeout, and retries.
 */
export async function fetchWithRetry(url, options = {}) {
    const {
        timeoutMs = 10000,
        maxRetries = 2,
        maxBytes = DEFAULT_MAX_BYTES,
        headers = {},
        allowPrivateHosts = false,
        maxRedirects = 5,
        followRedirects = true,
        readBody = true,
    } = options;

    let lastError = null;

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
        const startedAt = Date.now();
        try {
            let currentUrl = url;
            let response = null;
            const redirectChain = [];

            for (let hop = 0; hop <= maxRedirects; hop++) {
                await assertSafeRemoteUrl(currentUrl, allowPrivateHosts);
                const controller = new AbortController();
                const timer = setTimeout(() => controller.abort(), timeoutMs);

                try {
                    response = await fetch(currentUrl, {
                        method: 'GET',
                        redirect: 'manual',
                        signal: controller.signal,
                        headers: {
                            'Accept-Encoding': 'gzip, deflate, br',
                            ...headers,
                        },
                    });
                } finally {
                    clearTimeout(timer);
                }

                if (followRedirects && response.status >= 300 && response.status < 400) {
                    const location = response.headers.get('location');
                    try {
                        await response.body?.cancel();
                    } catch {
                        // ignore
                    }
                    if (!location) break;
                    const nextUrl = new URL(location, currentUrl).toString();
                    redirectChain.push({ status: response.status, from: currentUrl, to: nextUrl });
                    currentUrl = nextUrl;
                    if (hop === maxRedirects) {
                        throw new Error(`Exceeded max redirects (${maxRedirects})`);
                    }
                    continue;
                }
                break;
            }

            if (!response) {
                throw new Error('No HTTP response received');
            }

            if (RETRYABLE_STATUS.has(response.status) && attempt < maxRetries) {
                try {
                    await response.body?.cancel();
                } catch {
                    // ignore
                }
                const jitter = Math.floor(Math.random() * 150);
                await sleep(300 * (attempt + 1) + jitter);
                continue;
            }

            const setCookies = typeof response.headers.getSetCookie === 'function'
                ? response.headers.getSetCookie()
                : [];

            let text = '';
            let bytes = 0;
            let truncated = false;
            if (readBody) {
                const bodyRes = await readCappedText(response, maxBytes);
                text = bodyRes.text;
                bytes = bodyRes.bytes;
                truncated = bodyRes.truncated;
            } else {
                try {
                    await response.body?.cancel();
                } catch {
                    // ignore
                }
            }

            const normalizedHeaders = {};
            response.headers.forEach((value, key) => {
                normalizedHeaders[key.toLowerCase()] = value;
            });

            return {
                ok: response.status >= 200 && response.status < 300,
                status: response.status,
                url,
                finalUrl: currentUrl,
                redirectChain,
                headers: normalizedHeaders,
                setCookies,
                contentType: normalizedHeaders['content-type'] || '',
                body: text,
                bytes,
                truncated,
                latencyMs: Date.now() - startedAt,
                error: null,
            };
        } catch (err) {
            lastError = err;
            if (err?.message?.startsWith('Blocked ') || err?.message?.startsWith('Unsupported protocol')) {
                break;
            }
            if (attempt < maxRetries) {
                const jitter = Math.floor(Math.random() * 150);
                await sleep(300 * (attempt + 1) + jitter);
            }
        }
    }

    return {
        ok: false,
        status: 0,
        url,
        finalUrl: url,
        redirectChain: [],
        headers: {},
        setCookies: [],
        contentType: '',
        body: '',
        bytes: 0,
        truncated: false,
        latencyMs: 0,
        error: lastError ? (lastError.name === 'AbortError' ? `Timeout after ${timeoutMs}ms` : lastError.message) : 'Request failed',
    };
}
