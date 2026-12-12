import { fetchWithRetry } from '../http.js';

/**
 * Analyzes Strict-Transport-Security header attributes.
 */
export function parseHstsHeader(value) {
    if (!value || typeof value !== 'string') {
        return {
            present: false,
            raw: null,
            maxAge: 0,
            includeSubDomains: false,
            preload: false,
            strong: false,
        };
    }
    const maxAgeMatch = value.match(/max-age\s*=\s*"?(\d+)"?/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    const includeSubDomains = /;\s*includeSubDomains\b/i.test(value) || /^includeSubDomains\b/i.test(value);
    const preload = /;\s*preload\b/i.test(value);
    return {
        present: true,
        raw: value,
        maxAge,
        includeSubDomains,
        preload,
        strong: maxAge >= 31536000, // >= 1 year
    };
}

/**
 * Analyzes Content-Security-Policy header for presence and common weaknesses.
 */
export function parseCspHeader(value) {
    if (!value || typeof value !== 'string') {
        return {
            present: false,
            rawPreview: null,
            hasUnsafeInline: false,
            hasUnsafeEval: false,
            hasWildcardSource: false,
            hasFrameAncestors: false,
            hasUpgradeInsecureRequests: false,
        };
    }
    const lower = value.toLowerCase();
    const hasUnsafeInline = lower.includes("'unsafe-inline'");
    const hasUnsafeEval = lower.includes("'unsafe-eval'");
    const hasFrameAncestors = /(?:^|;)\s*frame-ancestors\b/.test(lower);
    const hasUpgradeInsecureRequests = /(?:^|;)\s*upgrade-insecure-requests\b/.test(lower);
    // Check wildcard * in default-src or script-src directives
    const scriptOrDefault = lower.split(';').filter((d) => /^\s*(default-src|script-src)\b/.test(d)).join(' ');
    const hasWildcardSource = /\s\*(?:\s|$)/.test(scriptOrDefault);

    return {
        present: true,
        rawPreview: value.slice(0, 300),
        hasUnsafeInline,
        hasUnsafeEval,
        hasWildcardSource,
        hasFrameAncestors,
        hasUpgradeInsecureRequests,
    };
}

/**
 * Audits Set-Cookie headers for missing Secure, HttpOnly, and SameSite security attributes.
 */
export function auditSetCookies(setCookies = []) {
    const cookies = [];
    let insecureCount = 0;

    for (const raw of setCookies || []) {
        const parts = String(raw).split(';').map((p) => p.trim());
        const nameValue = parts[0] || '';
        const eqIdx = nameValue.indexOf('=');
        const name = eqIdx > 0 ? nameValue.slice(0, eqIdx).trim() : nameValue;
        const attrs = parts.slice(1).map((a) => a.toLowerCase());

        const hasSecure = attrs.includes('secure');
        const hasHttpOnly = attrs.includes('httponly');
        const sameSiteAttr = attrs.find((a) => a.startsWith('samesite='));
        const sameSite = sameSiteAttr ? sameSiteAttr.split('=')[1] : null;
        const issues = [];
        if (!hasSecure) issues.push('Missing Secure');
        if (!hasHttpOnly) issues.push('Missing HttpOnly');
        if (!sameSite) issues.push('Missing SameSite');
        if (sameSite === 'none' && !hasSecure) issues.push('SameSite=None requires Secure');

        if (!hasSecure || !sameSite) {
            insecureCount += 1;
        }
        cookies.push({
            name,
            hasSecure,
            hasHttpOnly,
            sameSite,
            issues,
        });
    }

    return {
        totalCookies: cookies.length,
        insecureCount,
        cookies: cookies.slice(0, 20),
    };
}

/**
 * Evaluates all OWASP HTTP security headers, info disclosure headers, CORS, and HTML mixed-content risks.
 */
export function analyzeHttpSecurityResponse(res) {
    const h = res?.headers || {};
    const hsts = parseHstsHeader(h['strict-transport-security']);
    const csp = parseCspHeader(h['content-security-policy']);
    const xFrameOptions = h['x-frame-options'] || null;
    const xContentTypeOptions = h['x-content-type-options'] || null;
    const referrerPolicy = h['referrer-policy'] || null;
    const permissionsPolicy = h['permissions-policy'] || h['feature-policy'] || null;
    const coop = h['cross-origin-opener-policy'] || null;
    const corp = h['cross-origin-resource-policy'] || null;
    const coep = h['cross-origin-embedder-policy'] || null;

    const clickjackingProtected = Boolean(xFrameOptions) || csp.hasFrameAncestors;
    const nosniffEnabled = String(xContentTypeOptions || '').toLowerCase().includes('nosniff');

    const serverHeader = h.server || null;
    const xPoweredBy = h['x-powered-by'] || null;
    const versionRegex = /\/\d+\.\d+/;
    const exposesServerVersion = Boolean(
        (serverHeader && versionRegex.test(serverHeader))
        || (xPoweredBy && (versionRegex.test(xPoweredBy) || xPoweredBy.length > 0)),
    );

    const corsAllowOrigin = h['access-control-allow-origin'] || null;
    const corsAllowCredentials = String(h['access-control-allow-credentials'] || '').toLowerCase() === 'true';
    const unsafeCors = corsAllowOrigin === '*' && corsAllowCredentials;

    const cookieAudit = auditSetCookies(res?.setCookies || []);

    // Lightweight regex check for explicit http:// external script or form-action on HTTPS pages
    const body = String(res?.body || '');
    const insecureScriptMatches = body.match(/<script\b[^>]*\bsrc\s*=\s*["']http:\/\/[^"']+["']/gi) || [];
    const insecureFormMatches = body.match(/<form\b[^>]*\baction\s*=\s*["']http:\/\/[^"']+["']/gi) || [];
    const mixedContentRisk = (res?.finalUrl || '').startsWith('https://')
        && (insecureScriptMatches.length > 0 || insecureFormMatches.length > 0);

    const coreHeadersPresent = [
        hsts.present,
        csp.present,
        clickjackingProtected,
        nosniffEnabled,
        Boolean(referrerPolicy),
        Boolean(permissionsPolicy),
        Boolean(coop || corp),
    ].filter(Boolean).length;

    return {
        statusCode: res?.status || 0,
        finalUrl: res?.finalUrl || null,
        latencyMs: res?.latencyMs || 0,
        hsts,
        csp,
        xFrameOptions,
        clickjackingProtected,
        xContentTypeOptions,
        nosniffEnabled,
        referrerPolicy,
        permissionsPolicy,
        coop,
        corp,
        coep,
        serverHeader,
        xPoweredBy,
        exposesServerVersion,
        corsAllowOrigin,
        corsAllowCredentials,
        unsafeCors,
        cookieAudit,
        mixedContentRisk,
        insecureScriptsCount: insecureScriptMatches.length,
        insecureFormsCount: insecureFormMatches.length,
        securityHeadersCount: coreHeadersPresent,
    };
}

/**
 * Parses /.well-known/security.txt per RFC 9116.
 */
export function parseSecurityTxt(res) {
    if (!res || !res.ok || !res.body) {
        return {
            found: false,
            statusCode: res?.status || 0,
            hasContact: false,
            contacts: [],
            expires: null,
            isExpired: false,
            encryption: null,
            policy: null,
        };
    }

    const ct = String(res.contentType || '').toLowerCase();
    if (ct.includes('text/html') || /^\s*<!doctype|^\s*<html/i.test(res.body)) {
        return {
            found: false,
            statusCode: res.status,
            hasContact: false,
            contacts: [],
            expires: null,
            isExpired: false,
            encryption: null,
            policy: null,
            rejectedReason: 'HTML soft-404 response',
        };
    }

    const contacts = [];
    let expires = null;
    let encryption = null;
    let policy = null;

    for (const rawLine of res.body.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        const idx = line.indexOf(':');
        if (idx === -1) continue;
        const field = line.slice(0, idx).trim().toLowerCase();
        const val = line.slice(idx + 1).trim();
        if (field === 'contact' && val) contacts.push(val);
        else if (field === 'expires' && val && !expires) expires = val;
        else if (field === 'encryption' && val && !encryption) encryption = val;
        else if (field === 'policy' && val && !policy) policy = val;
    }

    let isExpired = false;
    if (expires) {
        const ts = Date.parse(expires);
        if (!Number.isNaN(ts)) {
            isExpired = ts < Date.now();
        }
    }

    const valid = contacts.length > 0;
    return {
        found: valid,
        statusCode: res.status,
        hasContact: contacts.length > 0,
        contacts: contacts.slice(0, 5),
        expires,
        isExpired,
        encryption,
        policy,
    };
}

/**
 * Probes HTTP->HTTPS redirect, HTTPS security headers/cookies, and /.well-known/security.txt.
 */
export async function probeHttpSecurity(target, options = {}) {
    const {
        timeoutMs = 10000,
        maxRetries = 2,
        checkHttpHeaders = true,
        checkTls = true,
        allowPrivateHosts = false,
        userAgent = 'Mozilla/5.0 (compatible; DomainSecurityAuditor/1.0; +https://apify.com)',
    } = options;

    const reqHeaders = {
        'User-Agent': userAgent,
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    };

    const tasks = [];

    if (checkTls) {
        tasks.push(
            fetchWithRetry(target.httpProbeUrl, {
                timeoutMs: Math.min(timeoutMs, 8000),
                maxRetries: 1,
                followRedirects: true,
                maxRedirects: 4,
                readBody: false,
                headers: reqHeaders,
                allowPrivateHosts,
            }),
        );
    } else {
        tasks.push(Promise.resolve(null));
    }

    if (checkHttpHeaders) {
        tasks.push(
            fetchWithRetry(target.auditedUrl, {
                timeoutMs,
                maxRetries,
                followRedirects: true,
                maxRedirects: 5,
                readBody: true,
                maxBytes: 384 * 1024,
                headers: reqHeaders,
                allowPrivateHosts,
            }),
        );
        tasks.push(
            fetchWithRetry(`${target.origin}/.well-known/security.txt`, {
                timeoutMs: Math.min(timeoutMs, 7000),
                maxRetries: 1,
                followRedirects: true,
                maxRedirects: 3,
                readBody: true,
                maxBytes: 64 * 1024,
                headers: { 'User-Agent': userAgent, Accept: 'text/plain,*/*' },
                allowPrivateHosts,
            }),
        );
    } else {
        tasks.push(Promise.resolve(null), Promise.resolve(null));
    }

    const [httpRes, httpsRes, secTxtRes] = await Promise.all(tasks);

    const redirectsToHttps = Boolean(
        httpRes
        && httpRes.finalUrl
        && httpRes.finalUrl.toLowerCase().startsWith('https://'),
    );
    const firstHopUpgradesHttps = Boolean(
        httpRes
        && Array.isArray(httpRes.redirectChain)
        && httpRes.redirectChain.length > 0
        && httpRes.redirectChain[0].to.toLowerCase().startsWith('https://'),
    );

    const headersAnalysis = httpsRes && !httpsRes.error
        ? analyzeHttpSecurityResponse(httpsRes)
        : null;
    const securityTxt = secTxtRes ? parseSecurityTxt(secTxtRes) : { found: false };

    return {
        httpRedirect: {
            checked: Boolean(httpRes),
            redirectsToHttps,
            firstHopUpgradesHttps,
            finalUrl: httpRes?.finalUrl || null,
            statusCode: httpRes?.status || 0,
            hops: httpRes?.redirectChain?.length || 0,
            error: httpRes?.error || null,
        },
        https: {
            checked: Boolean(httpsRes),
            reachable: Boolean(httpsRes && !httpsRes.error && httpsRes.status > 0),
            error: httpsRes?.error || null,
            ...(headersAnalysis || {}),
        },
        securityTxt,
    };
}
