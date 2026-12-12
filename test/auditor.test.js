import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
    normalizeTarget,
    getApexDomain,
    collectUniqueTargets,
    isPrivateIp,
} from '../src/url.js';
import {
    parseSpfRecord,
    evaluateSpfChain,
    parseDmarcRecord,
    detectEmailProvider,
    detectDnsProvider,
    extractVerificationTokens,
} from '../src/probes/dns.js';
import { parsePeerCertificate } from '../src/probes/tls.js';
import {
    parseHstsHeader,
    parseCspHeader,
    auditSetCookies,
    analyzeHttpSecurityResponse,
    parseSecurityTxt,
} from '../src/probes/httpSecurity.js';
import { parseRdapResponse } from '../src/probes/rdap.js';
import { scoreSecurityAudit } from '../src/scoring.js';
import { runActor } from '../src/main.js';

test('URL normalization, apex domain extraction, and SSRF guard', () => {
    assert.equal(isPrivateIp('127.0.0.1'), true);
    assert.equal(isPrivateIp('169.254.169.254'), true);
    assert.equal(isPrivateIp('10.0.0.5'), true);
    assert.equal(isPrivateIp('172.16.0.1'), true);
    assert.equal(isPrivateIp('192.168.10.1'), true);
    assert.equal(isPrivateIp('::1'), true);
    assert.equal(isPrivateIp('1.1.1.1'), false);

    assert.equal(getApexDomain('www.bbc.co.uk'), 'bbc.co.uk');
    assert.equal(getApexDomain('mail.portal.example.com.vn'), 'example.com.vn');
    assert.equal(getApexDomain('docs.stripe.com'), 'stripe.com');

    const fromEmail = normalizeTarget('secops@stripe.com');
    assert.equal(fromEmail.domain, 'stripe.com');
    assert.equal(fromEmail.apexDomain, 'stripe.com');

    assert.equal(normalizeTarget('http://localhost:3000'), null);
    assert.equal(normalizeTarget('http://169.254.169.254/latest/meta-data'), null);
    assert.equal(normalizeTarget('javascript:alert(1)'), null);

    const collected = collectUniqueTargets({
        targets: ['stripe.com', 'https://www.stripe.com/', 'http://127.0.0.1', 'apify.com'],
        startUrls: [{ url: 'https://apify.com' }, { url: 'https://cloudflare.com' }],
        maxDomains: 2,
    });

    assert.equal(collected.targets.length, 2);
    assert.deepEqual(collected.targets.map((t) => t.domain), ['stripe.com', 'apify.com']);
    assert.equal(collected.rejectedInputs.length, 1);
    assert.ok(collected.duplicatesSkipped >= 1);
});

test('SPF parser & recursive 10-DNS-lookup limit evaluator', async () => {
    const simple = parseSpfRecord('v=spf1 ip4:192.0.2.1 include:_spf.google.com -all');
    assert.equal(simple.isValidSyntax, true);
    assert.equal(simple.policy, 'hardfail');
    assert.equal(simple.directLookups, 1);
    assert.equal(simple.ip4Count, 1);

    const mockDns = {
        'good.example': ['v=spf1 include:_spf1.good.example ~all'],
        '_spf1.good.example': ['v=spf1 ip4:198.51.100.0/24 -all'],
        'overlimit.example': ['v=spf1 a mx include:a.ex include:b.ex include:c.ex -all'],
        'a.ex': ['v=spf1 include:d.ex include:e.ex include:f.ex -all'],
        'b.ex': ['v=spf1 include:g.ex include:h.ex -all'],
        'c.ex': ['v=spf1 a mx -all'],
        'd.ex': ['v=spf1 ip4:1.2.3.4 -all'],
        'multi.example': ['v=spf1 -all', 'v=spf1 ~all'],
    };
    const resolver = async (d) => mockDns[d] || [];

    const goodRes = await evaluateSpfChain('good.example', resolver);
    assert.equal(goodRes.valid, true);
    assert.equal(goodRes.totalRecursiveLookups, 1);
    assert.equal(goodRes.exceeds10LookupLimit, false);
    assert.equal(goodRes.policy, 'softfail');

    const overRes = await evaluateSpfChain('overlimit.example', resolver);
    assert.equal(overRes.found, true);
    assert.equal(overRes.exceeds10LookupLimit, true);
    assert.equal(overRes.valid, false);
    assert.ok(overRes.totalRecursiveLookups > 10);

    const multiRes = await evaluateSpfChain('multi.example', resolver);
    assert.equal(multiRes.multipleSpfRecords, true);
    assert.equal(multiRes.valid, false);
});

test('DMARC, provider detection, and TXT verification token parsing', () => {
    const dmarc = parseDmarcRecord('v=DMARC1; p=reject; sp=quarantine; pct=100; adkim=s; rua=mailto:dmarc@example.com');
    assert.equal(dmarc.found, true);
    assert.equal(dmarc.valid, true);
    assert.equal(dmarc.policy, 'reject');
    assert.equal(dmarc.subdomainPolicy, 'quarantine');
    assert.equal(dmarc.enforced, true);
    assert.deepEqual(dmarc.rua, ['mailto:dmarc@example.com']);

    assert.equal(detectEmailProvider([{ exchange: 'aspmx.l.google.com' }]), 'Google Workspace');
    assert.equal(detectDnsProvider(['ns1.cloudflare.com']), 'Cloudflare');
    assert.deepEqual(
        extractVerificationTokens(['google-site-verification=abc', 'slack-domain-verification=xyz']),
        ['Google Search Console / Workspace', 'Slack'],
    );
});

test('HTTP security headers, Set-Cookie audit, CORS hazard, and security.txt RFC 9116', () => {
    const hsts = parseHstsHeader('max-age=31536000; includeSubDomains; preload');
    assert.equal(hsts.strong, true);
    assert.equal(hsts.includeSubDomains, true);
    assert.equal(hsts.preload, true);

    const csp = parseCspHeader("default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'");
    assert.equal(csp.present, true);
    assert.equal(csp.hasUnsafeInline, true);
    assert.equal(csp.hasFrameAncestors, true);

    const cookies = auditSetCookies([
        'session=abc; Path=/; Secure; HttpOnly; SameSite=Lax',
        'prefs=1; Path=/',
    ]);
    assert.equal(cookies.totalCookies, 2);
    assert.equal(cookies.insecureCount, 1);

    const httpAnalysis = analyzeHttpSecurityResponse({
        status: 200,
        finalUrl: 'https://example.com/',
        latencyMs: 42,
        headers: {
            'strict-transport-security': 'max-age=31536000; includeSubDomains',
            'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
            'x-content-type-options': 'nosniff',
            'referrer-policy': 'strict-origin-when-cross-origin',
            'permissions-policy': 'camera=()',
            'cross-origin-opener-policy': 'same-origin',
            'access-control-allow-origin': '*',
            'access-control-allow-credentials': 'true',
            'x-powered-by': 'Express/4.18',
        },
        setCookies: ['sid=123; Path=/'],
        body: '<html><body><script src="http://cdn.example.com/app.js"></script></body></html>',
    });
    assert.equal(httpAnalysis.unsafeCors, true);
    assert.equal(httpAnalysis.exposesServerVersion, true);
    assert.equal(httpAnalysis.mixedContentRisk, true);
    assert.equal(httpAnalysis.clickjackingProtected, true);

    const secTxt = parseSecurityTxt({
        ok: true,
        status: 200,
        contentType: 'text/plain',
        body: 'Contact: mailto:sec@example.com\nExpires: 2030-01-01T00:00:00Z\n',
    });
    assert.equal(secTxt.found, true);
    assert.equal(secTxt.isExpired, false);

    const htmlSoft404 = parseSecurityTxt({
        ok: true,
        status: 200,
        contentType: 'text/html',
        body: '<!doctype html><html><body>404</body></html>',
    });
    assert.equal(htmlSoft404.found, false);
});

test('TLS certificate & RDAP parsers extract expiry and lock statuses', () => {
    const future = new Date(Date.now() + 60 * 24 * 60 * 60 * 1000).toUTCString();
    const past = new Date(Date.now() - 60 * 24 * 60 * 60 * 1000).toUTCString();

    const parsedCert = parsePeerCertificate(
        {
            subject: { CN: 'example.com' },
            issuer: { CN: 'R10', O: "Let's Encrypt" },
            valid_from: past,
            valid_to: future,
            subjectaltname: 'DNS:example.com, DNS:www.example.com',
            serialNumber: '01AB',
            fingerprint256: 'AA:BB',
        },
        'example.com',
        true,
        null,
    );
    assert.equal(parsedCert.hasCertificate, true);
    assert.equal(parsedCert.hostnameMatchesCert, true);
    assert.equal(parsedCert.isExpired, false);
    assert.ok(parsedCert.daysRemaining >= 58);

    const rdap = parseRdapResponse({
        status: ['client transfer prohibited'],
        events: [
            { eventAction: 'registration', eventDate: '2020-01-01T00:00:00Z' },
            { eventAction: 'expiration', eventDate: '2029-01-01T00:00:00Z' },
        ],
        entities: [
            { roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Cloudflare Registrar']]] },
        ],
    });
    assert.equal(rdap.available, true);
    assert.equal(rdap.registrarName, 'Cloudflare Registrar');
    assert.equal(rdap.transferLockEnabled, true);
    assert.ok(rdap.daysUntilExpiry > 100);
});

test('Scoring engine grades hardened vs exposed domains accurately', () => {
    const strong = scoreSecurityAudit({
        dns: {
            domain: 'hardened.example',
            nsCount: 2,
            caaConfigured: true,
            dnssec: { checked: true, enabled: true },
            ipv6Supported: true,
            emailAuth: {
                checked: true,
                mxFound: true,
                spf: { found: true, multipleSpfRecords: false, exceeds10LookupLimit: false, policy: 'hardfail' },
                dmarc: { found: true, valid: true, policy: 'reject', pct: 100, rua: ['mailto:d@ex'] },
                dkim: { found: true },
                mtaSts: { dnsFound: true, policyFound: true, mode: 'enforce' },
                tlsRpt: { found: true },
                bimi: { found: false },
            },
        },
        tls: {
            checked: true,
            connected: true,
            hasCertificate: true,
            authorized: true,
            hostnameMatchesCert: true,
            isExpired: false,
            daysRemaining: 80,
            protocol: 'TLSv1.3',
        },
        httpSec: {
            httpRedirect: { checked: true, redirectsToHttps: true },
            https: {
                checked: true,
                reachable: true,
                hsts: { present: true, strong: true, includeSubDomains: true },
                csp: { present: true, hasUnsafeInline: false, hasUnsafeEval: false, hasWildcardSource: false },
                clickjackingProtected: true,
                nosniffEnabled: true,
                referrerPolicy: 'strict-origin',
                permissionsPolicy: 'camera=()',
                cookieAudit: { insecureCount: 0 },
                unsafeCors: false,
                mixedContentRisk: false,
                exposesServerVersion: false,
                coop: 'same-origin',
                corp: 'same-origin',
            },
            securityTxt: { found: true, isExpired: false },
        },
        rdap: { available: true, transferLockEnabled: true, daysUntilExpiry: 365 },
    });

    assert.equal(strong.overallScore, 100);
    assert.equal(strong.grade, 'A+');
    assert.equal(strong.riskLevel, 'Low');
    assert.equal(strong.recommendations.length, 0);

    const weak = scoreSecurityAudit({
        dns: {
            domain: 'weak.example',
            nsCount: 1,
            caaConfigured: false,
            dnssec: { checked: true, enabled: false },
            ipv6Supported: false,
            emailAuth: {
                checked: true,
                mxFound: true,
                spf: { found: true, multipleSpfRecords: false, exceeds10LookupLimit: true, totalRecursiveLookups: 14, policy: 'pass_all' },
                dmarc: { found: false, valid: false, policy: 'missing', pct: 0, rua: [] },
                dkim: { found: false },
                mtaSts: { dnsFound: false, policyFound: false },
                tlsRpt: { found: false },
                bimi: { found: false },
            },
        },
        tls: { checked: true, connected: false, hasCertificate: false, error: 'ECONNREFUSED' },
        httpSec: {
            httpRedirect: { checked: true, redirectsToHttps: false },
            https: { checked: true, reachable: false, error: 'ECONNREFUSED' },
            securityTxt: { found: false },
        },
        rdap: { available: false },
    });

    assert.ok(weak.overallScore < 30);
    assert.equal(weak.grade, 'F');
    assert.equal(weak.riskLevel, 'Critical');
    assert.ok(weak.counts.criticalIssuesCount >= 2);
});

test('End-to-end Actor run against live local mock HTTP server + PPE charging log', async () => {
    const server = http.createServer((req, res) => {
        if (req.url === '/.well-known/security.txt') {
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end('Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00Z\n');
            return;
        }
        res.writeHead(200, {
            'Content-Type': 'text/html',
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
            'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'strict-origin-when-cross-origin',
            'Permissions-Policy': 'camera=()',
            'Cross-Origin-Opener-Policy': 'same-origin',
        });
        res.end('<!doctype html><html><body><h1>Hardened Local Test</h1></body></html>');
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const baseUrl = `http://127.0.0.1:${port}/`;

    const tempStorage = fs.mkdtempSync(path.join(os.tmpdir(), 'apify-sec-test-'));
    const kvsDir = path.join(tempStorage, 'key_value_stores', 'default');
    fs.mkdirSync(kvsDir, { recursive: true });
    fs.writeFileSync(
        path.join(kvsDir, 'INPUT.json'),
        JSON.stringify({
            targets: [baseUrl],
            concurrency: 1,
            checkEmailAuth: false,
            checkTls: false,
            checkDnssec: false,
            checkRdap: false,
            checkHttpHeaders: true,
        }),
    );

    const prevEnv = {
        CRAWLEE_STORAGE_DIR: process.env.CRAWLEE_STORAGE_DIR,
        CRAWLEE_PURGE_ON_START: process.env.CRAWLEE_PURGE_ON_START,
        ACTOR_TEST_PAY_PER_EVENT: process.env.ACTOR_TEST_PAY_PER_EVENT,
        ACTOR_USE_CHARGING_LOG_DATASET: process.env.ACTOR_USE_CHARGING_LOG_DATASET,
        ACTOR_MAX_TOTAL_CHARGE_USD: process.env.ACTOR_MAX_TOTAL_CHARGE_USD,
    };

    try {
        process.env.CRAWLEE_STORAGE_DIR = tempStorage;
        process.env.CRAWLEE_PURGE_ON_START = '0';
        process.env.ACTOR_TEST_PAY_PER_EVENT = 'true';
        process.env.ACTOR_USE_CHARGING_LOG_DATASET = 'true';
        process.env.ACTOR_MAX_TOTAL_CHARGE_USD = '5';

        await runActor({ allowPrivateHosts: true, exitProcess: false });

        const defaultDatasetDir = path.join(tempStorage, 'datasets', 'default');
        const files = fs.readdirSync(defaultDatasetDir).filter((f) => f.endsWith('.json'));
        assert.equal(files.length, 1);
        const item = JSON.parse(fs.readFileSync(path.join(defaultDatasetDir, files[0]), 'utf8'));
        assert.equal(item.status, 'ok');
        assert.equal(item.hstsEnabled, true);
        assert.equal(item.cspEnabled, true);
        assert.equal(item.securityTxtFound, true);

        const chargingLogDir = path.join(tempStorage, 'datasets', 'charging_log');
        const chargeFiles = fs.readdirSync(chargingLogDir).filter((f) => f.endsWith('.json'));
        assert.equal(chargeFiles.length, 1);
        const chargeItem = JSON.parse(fs.readFileSync(path.join(chargingLogDir, chargeFiles[0]), 'utf8'));
        assert.equal(chargeItem.eventName, 'domain-audited');
        assert.equal(chargeItem.chargedCount, 1);

        const summary = JSON.parse(fs.readFileSync(path.join(kvsDir, 'AUDIT_SUMMARY.json'), 'utf8'));
        assert.equal(summary.auditedCount, 1);
        assert.equal(summary.chargedCount, 1);
    } finally {
        for (const [k, v] of Object.entries(prevEnv)) {
            if (v === undefined) delete process.env[k];
            else process.env[k] = v;
        }
        await new Promise((resolve) => server.close(resolve));
        fs.rmSync(tempStorage, { recursive: true, force: true });
    }
});
