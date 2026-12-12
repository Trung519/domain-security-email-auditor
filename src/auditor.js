import { probeDnsAndEmail } from './probes/dns.js';
import { probeTlsCertificate } from './probes/tls.js';
import { probeHttpSecurity } from './probes/httpSecurity.js';
import { probeRdap } from './probes/rdap.js';
import { scoreSecurityAudit } from './scoring.js';

/**
 * Runs a complete domain security, TLS, DNS, HTTP header, RDAP, and email-auth audit for one target.
 */
export async function auditDomainSecurity(target, options = {}) {
    const startedAt = Date.now();
    const {
        timeoutMs = 10000,
        maxRetries = 2,
        checkEmailAuth = true,
        checkTls = true,
        checkHttpHeaders = true,
        checkDnssec = true,
        checkRdap = true,
        customDkimSelectors = [],
        userAgent = 'Mozilla/5.0 (compatible; DomainSecurityAuditor/1.0; +https://apify.com)',
        allowPrivateHosts = false,
    } = options;

    const [dnsRes, tlsRes, httpRes, rdapRes] = await Promise.all([
        probeDnsAndEmail(target, {
            timeoutMs,
            checkEmailAuth,
            checkDnssec,
            customDkimSelectors,
            allowPrivateHosts,
            userAgent,
        }),
        checkTls
            ? probeTlsCertificate(target, { timeoutMs, allowPrivateHosts })
            : Promise.resolve({ checked: false, connected: false, valid: false }),
        (checkTls || checkHttpHeaders)
            ? probeHttpSecurity(target, {
                timeoutMs,
                maxRetries,
                checkHttpHeaders,
                checkTls,
                allowPrivateHosts,
                userAgent,
            })
            : Promise.resolve({ httpRedirect: { checked: false }, https: { checked: false }, securityTxt: { found: false } }),
        checkRdap
            ? probeRdap(target.apexDomain || target.domain, { timeoutMs, allowPrivateHosts, userAgent })
            : Promise.resolve({ checked: false, available: false }),
    ]);

    const anyReachable = dnsRes.resolved || Boolean(tlsRes?.connected) || Boolean(httpRes?.https?.reachable);
    if (!anyReachable) {
        return {
            domain: target.domain,
            apexDomain: target.apexDomain,
            inputUrl: target.inputRaw,
            auditedUrl: target.auditedUrl,
            finalUrl: target.auditedUrl,
            status: 'error',
            error: tlsRes?.error || httpRes?.https?.error || 'Domain failed DNS resolution and TLS/HTTPS reachability',
            overallScore: 0,
            grade: 'F',
            riskLevel: 'Critical',
            emailAuthScore: 0,
            tlsScore: 0,
            headersScore: 0,
            dnsScore: 0,
            hygieneScore: 0,
            emailProvider: null,
            dnsProvider: null,
            spfValid: false,
            spfPolicy: 'missing',
            spfLookupCount: 0,
            spfExceedsLimit: false,
            dmarcFound: false,
            dmarcPolicy: 'missing',
            dkimFound: false,
            dkimSelectorsFound: [],
            mtaStsFound: false,
            tlsValid: false,
            tlsProtocol: null,
            tlsDaysRemaining: null,
            redirectsToHttps: false,
            hstsEnabled: false,
            cspEnabled: false,
            securityHeadersCount: 0,
            insecureCookiesCount: 0,
            caaConfigured: false,
            dnssecEnabled: false,
            securityTxtFound: false,
            domainExpiryDate: null,
            domainDaysRemaining: null,
            criticalIssuesCount: 0,
            highIssuesCount: 0,
            recommendationsCount: 0,
            topRecommendation: null,
            dns: dnsRes,
            tls: tlsRes,
            httpSecurity: httpRes,
            rdap: rdapRes,
            recommendations: [],
            durationMs: Date.now() - startedAt,
            auditedAt: new Date().toISOString(),
        };
    }

    const scoring = scoreSecurityAudit({
        dns: dnsRes,
        tls: tlsRes,
        httpSec: httpRes,
        rdap: rdapRes,
    });

    const spf = dnsRes.emailAuth?.spf || {};
    const dmarc = dnsRes.emailAuth?.dmarc || {};
    const dkim = dnsRes.emailAuth?.dkim || {};
    const mtaSts = dnsRes.emailAuth?.mtaSts || {};
    const https = httpRes?.https || {};

    return {
        domain: target.domain,
        apexDomain: target.apexDomain,
        inputUrl: target.inputRaw,
        auditedUrl: target.auditedUrl,
        finalUrl: https.finalUrl || target.auditedUrl,
        status: 'ok',
        error: null,
        overallScore: scoring.overallScore,
        grade: scoring.grade,
        riskLevel: scoring.riskLevel,
        emailAuthScore: scoring.categoryScores.emailAuth,
        tlsScore: scoring.categoryScores.tls,
        headersScore: scoring.categoryScores.headers,
        dnsScore: scoring.categoryScores.dns,
        hygieneScore: scoring.categoryScores.hygiene,
        emailProvider: dnsRes.emailAuth?.emailProvider || null,
        dnsProvider: dnsRes.dnsProvider || null,
        spfValid: Boolean(spf.valid),
        spfPolicy: spf.policy || 'missing',
        spfLookupCount: spf.totalRecursiveLookups || 0,
        spfExceedsLimit: Boolean(spf.exceeds10LookupLimit),
        dmarcFound: Boolean(dmarc.found),
        dmarcPolicy: dmarc.policy || 'missing',
        dkimFound: Boolean(dkim.found),
        dkimSelectorsFound: dkim.selectorsFound || [],
        mtaStsFound: Boolean(mtaSts.dnsFound && mtaSts.policyFound),
        tlsValid: Boolean(tlsRes?.valid),
        tlsProtocol: tlsRes?.protocol || null,
        tlsDaysRemaining: tlsRes?.daysRemaining ?? null,
        redirectsToHttps: Boolean(httpRes?.httpRedirect?.redirectsToHttps),
        hstsEnabled: Boolean(https.hsts?.present),
        cspEnabled: Boolean(https.csp?.present),
        securityHeadersCount: https.securityHeadersCount || 0,
        insecureCookiesCount: https.cookieAudit?.insecureCount || 0,
        caaConfigured: Boolean(dnsRes.caaConfigured),
        dnssecEnabled: Boolean(dnsRes.dnssec?.enabled),
        securityTxtFound: Boolean(httpRes?.securityTxt?.found),
        domainExpiryDate: rdapRes?.expirationDate ? rdapRes.expirationDate.slice(0, 10) : null,
        domainDaysRemaining: rdapRes?.daysUntilExpiry ?? null,
        criticalIssuesCount: scoring.counts.criticalIssuesCount,
        highIssuesCount: scoring.counts.highIssuesCount,
        recommendationsCount: scoring.counts.recommendationsCount,
        topRecommendation: scoring.topRecommendation,
        dns: dnsRes,
        tls: tlsRes,
        httpSecurity: httpRes,
        rdap: rdapRes,
        recommendations: scoring.recommendations,
        durationMs: Date.now() - startedAt,
        auditedAt: new Date().toISOString(),
    };
}
