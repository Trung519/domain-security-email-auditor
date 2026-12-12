import { fetchWithRetry } from '../http.js';

let ianaBootstrapPromise = null;

/**
 * Loads and caches the official IANA RDAP DNS bootstrap table once per Actor run.
 */
async function getIanaRdapMap(timeoutMs, allowPrivateHosts, userAgent) {
    if (!ianaBootstrapPromise) {
        ianaBootstrapPromise = (async () => {
            const res = await fetchWithRetry('https://data.iana.org/rdap/dns.json', {
                timeoutMs: Math.min(timeoutMs, 7000),
                maxRetries: 1,
                maxBytes: 512 * 1024,
                headers: { Accept: 'application/json', 'User-Agent': userAgent },
                allowPrivateHosts,
            });
            const map = new Map();
            if (res.ok && res.body) {
                try {
                    const json = JSON.parse(res.body);
                    for (const entry of json.services || []) {
                        const tlds = entry[0] || [];
                        const urls = entry[1] || [];
                        const base = urls.find((u) => u.startsWith('https://')) || urls[0];
                        if (!base) continue;
                        const normalizedBase = base.endsWith('/') ? base : `${base}/`;
                        for (const tld of tlds) {
                            map.set(String(tld).toLowerCase(), normalizedBase);
                        }
                    }
                } catch {
                    // ignore malformed bootstrap JSON
                }
            }
            return map;
        })();
    }
    return ianaBootstrapPromise;
}

/**
 * Extracts registrar name, registration/expiration dates, days remaining, and EPP lock flags from an RDAP JSON object.
 */
export function parseRdapResponse(json) {
    if (!json || typeof json !== 'object') {
        return { available: false };
    }

    const events = Array.isArray(json.events) ? json.events : [];
    const findEvent = (action) => events.find((e) => String(e.eventAction).toLowerCase() === action)?.eventDate || null;

    const registrationDate = findEvent('registration');
    const expirationDate = findEvent('expiration');
    const lastChangedDate = findEvent('last changed');

    let daysUntilExpiry = null;
    if (expirationDate) {
        const ts = Date.parse(expirationDate);
        if (!Number.isNaN(ts)) {
            daysUntilExpiry = Math.floor((ts - Date.now()) / (1000 * 60 * 60 * 24));
        }
    }

    let domainAgeYears = null;
    if (registrationDate) {
        const ts = Date.parse(registrationDate);
        if (!Number.isNaN(ts)) {
            domainAgeYears = Number(((Date.now() - ts) / (1000 * 60 * 60 * 24 * 365.25)).toFixed(1));
        }
    }

    let registrarName = null;
    const entities = Array.isArray(json.entities) ? json.entities : [];
    for (const entity of entities) {
        const roles = (entity.roles || []).map((r) => String(r).toLowerCase());
        if (roles.includes('registrar')) {
            const vcard = Array.isArray(entity.vcardArray) ? entity.vcardArray[1] : null;
            if (Array.isArray(vcard)) {
                const fnProp = vcard.find((item) => Array.isArray(item) && item[0] === 'fn');
                if (fnProp && fnProp[3]) {
                    registrarName = String(fnProp[3]);
                    break;
                }
            }
            if (!registrarName && entity.handle) {
                registrarName = String(entity.handle);
            }
        }
    }

    const statuses = Array.isArray(json.status) ? json.status.map(String) : [];
    const transferLockEnabled = statuses.some((s) => s.toLowerCase().includes('transfer prohibited'));
    const nameservers = Array.isArray(json.nameservers)
        ? json.nameservers.map((n) => n.ldhName).filter(Boolean)
        : [];

    return {
        available: true,
        registrarName,
        registrationDate,
        expirationDate,
        lastChangedDate,
        daysUntilExpiry,
        domainAgeYears,
        statuses,
        transferLockEnabled,
        nameservers,
    };
}

/**
 * Queries the authoritative RDAP server for the apex domain via IANA bootstrap.
 */
export async function probeRdap(apexDomain, options = {}) {
    const {
        timeoutMs = 10000,
        allowPrivateHosts = false,
        userAgent = 'Mozilla/5.0 (compatible; DomainSecurityAuditor/1.0; +https://apify.com)',
    } = options;

    const cleanApex = String(apexDomain || '').toLowerCase().replace(/\.$/, '');
    const parts = cleanApex.split('.').filter(Boolean);
    const tld = parts[parts.length - 1];
    if (!tld) {
        return { checked: false, available: false, reason: 'Invalid domain TLD' };
    }

    const rdapMap = await getIanaRdapMap(timeoutMs, allowPrivateHosts, userAgent);
    const base = rdapMap.get(tld);
    if (!base) {
        return {
            checked: true,
            available: false,
            tld,
            reason: `No authoritative IANA RDAP server listed for .${tld}`,
        };
    }

    const queryUrl = `${base}domain/${encodeURIComponent(cleanApex)}`;
    const res = await fetchWithRetry(queryUrl, {
        timeoutMs: Math.min(timeoutMs, 8000),
        maxRetries: 1,
        maxBytes: 256 * 1024,
        headers: {
            Accept: 'application/rdap+json, application/json',
            'User-Agent': userAgent,
        },
        allowPrivateHosts,
    });

    if (!res.ok || !res.body) {
        return {
            checked: true,
            available: false,
            tld,
            rdapServer: base,
            statusCode: res.status,
            reason: res.error || `RDAP HTTP ${res.status}`,
        };
    }

    try {
        const json = JSON.parse(res.body);
        return {
            checked: true,
            tld,
            rdapServer: base,
            ...parseRdapResponse(json),
        };
    } catch {
        return {
            checked: true,
            available: false,
            tld,
            rdapServer: base,
            reason: 'Non-JSON RDAP response',
        };
    }
}

export function resetRdapCacheForTests() {
    ianaBootstrapPromise = null;
}
