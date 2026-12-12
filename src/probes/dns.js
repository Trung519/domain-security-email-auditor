import { Resolver } from 'node:dns/promises';
import { fetchWithRetry } from '../http.js';

const DEFAULT_DKIM_SELECTORS = [
    'google',
    'selector1',
    'selector2',
    'default',
    'dkim',
    'k1',
    'k2',
    's1',
    's2',
    'mail',
    'mandrill',
    'pm',
    'protonmail',
    'zendesk1',
    'hs1',
    'hs2',
];

const EMAIL_PROVIDERS = [
    { name: 'Google Workspace', patterns: ['aspmx.l.google.com', 'googlemail.com', 'smtp.google.com'] },
    { name: 'Microsoft 365', patterns: ['mail.protection.outlook.com', 'eo.outlook.com'] },
    { name: 'Cloudflare Email Security / Routing', patterns: ['cf-emailsecurity.net', 'mx.cloudflare.net'] },
    { name: 'Proofpoint', patterns: ['pphosted.com', 'proofpoint.com'] },
    { name: 'Mimecast', patterns: ['mimecast.com'] },
    { name: 'Proton Mail', patterns: ['protonmail.ch', 'proton.me'] },
    { name: 'Zoho Mail', patterns: ['zoho.com', 'zoho.eu'] },
    { name: 'Fastmail', patterns: ['messagingengine.com'] },
    { name: 'Amazon WorkMail / SES', patterns: ['amazonses.com', 'awsapps.com'] },
    { name: 'Barracuda', patterns: ['barracudanetworks.com'] },
    { name: 'Mailgun', patterns: ['mailgun.org'] },
    { name: 'SendGrid', patterns: ['sendgrid.net'] },
    { name: 'ImprovMX', patterns: ['improvmx.com'] },
    { name: 'iCloud Mail', patterns: ['mail.icloud.com'] },
];

const DNS_PROVIDERS = [
    { name: 'Cloudflare', patterns: ['cloudflare.com', 'foundationdns.'] },
    { name: 'AWS Route 53', patterns: ['awsdns-'] },
    { name: 'Google Cloud DNS', patterns: ['googledomains.com', 'ns-cloud-'] },
    { name: 'NS1 (IBM)', patterns: ['nsone.net'] },
    { name: 'Akamai Edge DNS', patterns: ['akam.net', 'akamai.net'] },
    { name: 'Azure DNS', patterns: ['azure-dns.'] },
    { name: 'DigitalOcean', patterns: ['digitalocean.com'] },
    { name: 'GoDaddy', patterns: ['domaincontrol.com'] },
    { name: 'Namecheap', patterns: ['registrar-servers.com'] },
    { name: 'Porkbun', patterns: ['porkbun.com'] },
    { name: 'Vercel', patterns: ['vercel-dns.com'] },
    { name: 'Netlify', patterns: ['dns.netlify.com', 'nsone.net'] },
    { name: 'Hetzner', patterns: ['hetzner.'] },
    { name: 'DNSimple', patterns: ['dnsimple.com'] },
    { name: 'Dyn / Oracle', patterns: ['dynect.net', 'oraclecloud.net'] },
];

const VERIFICATION_PREFIXES = [
    { prefix: 'google-site-verification=', service: 'Google Search Console / Workspace' },
    { prefix: 'apple-domain-verification=', service: 'Apple Business / iCloud' },
    { prefix: 'ms=', service: 'Microsoft 365' },
    { prefix: 'atlassian-domain-verification=', service: 'Atlassian' },
    { prefix: 'docusign=', service: 'DocuSign' },
    { prefix: 'slack-domain-verification=', service: 'Slack' },
    { prefix: 'stripe-verification=', service: 'Stripe' },
    { prefix: 'facebook-domain-verification=', service: 'Meta / Facebook' },
    { prefix: 'anthropic-domain-verification', service: 'Anthropic' },
    { prefix: 'openai-domain-verification=', service: 'OpenAI' },
    { prefix: 'github-domain-verification', service: 'GitHub' },
    { prefix: 'miro-verification=', service: 'Miro' },
    { prefix: 'notion-domain-verification=', service: 'Notion' },
    { prefix: 'hubspot-developer-verification=', service: 'HubSpot' },
    { prefix: 'figma-domain-verification=', service: 'Figma' },
    { prefix: '1password-site-verification=', service: '1Password' },
];

function matchProvider(hosts, catalog) {
    const lowerHosts = (hosts || []).map((h) => String(h).toLowerCase());
    for (const entry of catalog) {
        if (lowerHosts.some((h) => entry.patterns.some((p) => h.includes(p)))) {
            return entry.name;
        }
    }
    return null;
}

export function detectEmailProvider(mxRecords) {
    return matchProvider((mxRecords || []).map((m) => m.exchange), EMAIL_PROVIDERS);
}

export function detectDnsProvider(nsRecords) {
    return matchProvider(nsRecords, DNS_PROVIDERS);
}

export function extractVerificationTokens(txtStrings) {
    const found = new Set();
    for (const txt of txtStrings || []) {
        const lower = txt.toLowerCase();
        for (const item of VERIFICATION_PREFIXES) {
            if (lower.startsWith(item.prefix)) {
                found.add(item.service);
            }
        }
    }
    return [...found];
}

/**
 * Parses a single SPF TXT record for DNS-querying mechanisms, qualifiers, and includes.
 */
export function parseSpfRecord(rawSpf) {
    const trimmed = String(rawSpf || '').trim();
    const tokens = trimmed.split(/\s+/).filter(Boolean);
    if (!tokens.length || tokens[0].toLowerCase() !== 'v=spf1') {
        return {
            isValidSyntax: false,
            policy: 'invalid',
            directLookups: 0,
            includes: [],
            redirectDomain: null,
            ip4Count: 0,
            ip6Count: 0,
            usesPtr: false,
        };
    }

    let directLookups = 0;
    const includes = [];
    let redirectDomain = null;
    let ip4Count = 0;
    let ip6Count = 0;
    let usesPtr = false;
    let policy = 'implicit_neutral';

    for (const token of tokens.slice(1)) {
        const lower = token.toLowerCase();

        // Check `all` mechanism & qualifier (+all, -all, ~all, ?all)
        if (/^[+\-~?]?all$/.test(lower)) {
            const qual = lower.length === 4 ? lower[0] : '+';
            if (qual === '-') policy = 'hardfail';
            else if (qual === '~') policy = 'softfail';
            else if (qual === '?') policy = 'neutral';
            else policy = 'pass_all';
            continue;
        }

        const bare = lower.replace(/^[+\-~?]/, '');

        if (bare.startsWith('include:')) {
            directLookups += 1;
            const target = bare.slice('include:'.length).trim();
            if (target) includes.push(target);
        } else if (bare.startsWith('redirect=')) {
            directLookups += 1;
            redirectDomain = bare.slice('redirect='.length).trim() || null;
        } else if (bare === 'a' || bare.startsWith('a:') || bare.startsWith('a/')) {
            directLookups += 1;
        } else if (bare === 'mx' || bare.startsWith('mx:') || bare.startsWith('mx/')) {
            directLookups += 1;
        } else if (bare === 'ptr' || bare.startsWith('ptr:')) {
            directLookups += 1;
            usesPtr = true;
        } else if (bare.startsWith('exists:')) {
            directLookups += 1;
        } else if (bare.startsWith('ip4:')) {
            ip4Count += 1;
        } else if (bare.startsWith('ip6:')) {
            ip6Count += 1;
        }
    }

    return {
        isValidSyntax: true,
        policy,
        directLookups,
        includes,
        redirectDomain,
        ip4Count,
        ip6Count,
        usesPtr,
    };
}

/**
 * Evaluates SPF including recursive include/redirect resolution to enforce RFC 7208's 10-DNS-lookup limit.
 */
export async function evaluateSpfChain(domain, resolveTxtFn) {
    const warnings = [];
    let rootTxts = [];
    try {
        rootTxts = await resolveTxtFn(domain);
    } catch {
        rootTxts = [];
    }

    const spfRecords = rootTxts.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
    if (spfRecords.length === 0) {
        return {
            found: false,
            valid: false,
            record: null,
            multipleSpfRecords: false,
            policy: 'missing',
            directLookups: 0,
            totalRecursiveLookups: 0,
            exceeds10LookupLimit: false,
            includes: [],
            usesDeprecatedPtr: false,
            warnings: ['Missing SPF TXT record (v=spf1)'],
        };
    }

    const multipleSpfRecords = spfRecords.length > 1;
    if (multipleSpfRecords) {
        warnings.push(`Multiple SPF records detected (${spfRecords.length}); RFC 7208 treats this as PermError.`);
    }

    const rootRaw = spfRecords[0];
    const rootParsed = parseSpfRecord(rootRaw);
    let totalRecursiveLookups = rootParsed.directLookups;
    let usesDeprecatedPtr = rootParsed.usesPtr;
    const visited = new Set([domain.toLowerCase()]);
    const allIncludes = [...rootParsed.includes];

    const queue = [];
    for (const inc of rootParsed.includes) queue.push({ domain: inc, depth: 1 });
    if (rootParsed.redirectDomain) queue.push({ domain: rootParsed.redirectDomain, depth: 1 });

    // Bounded BFS to prevent runaway loops or excessive DNS amplification
    let steps = 0;
    while (queue.length > 0 && steps < 25) {
        const current = queue.shift();
        const host = current.domain.toLowerCase();
        if (!host || visited.has(host) || current.depth > 6) continue;
        visited.add(host);
        steps += 1;

        let childTxts = [];
        try {
            childTxts = await resolveTxtFn(host);
        } catch {
            warnings.push(`Could not resolve SPF include: ${host}`);
            continue;
        }
        const childSpf = childTxts.find((t) => /^v=spf1(\s|$)/i.test(t.trim()));
        if (!childSpf) continue;

        const childParsed = parseSpfRecord(childSpf);
        totalRecursiveLookups += childParsed.directLookups;
        if (childParsed.usesPtr) usesDeprecatedPtr = true;

        for (const nested of childParsed.includes) {
            if (!allIncludes.includes(nested)) allIncludes.push(nested);
            if (!visited.has(nested.toLowerCase())) {
                queue.push({ domain: nested, depth: current.depth + 1 });
            }
        }
        if (childParsed.redirectDomain && !visited.has(childParsed.redirectDomain.toLowerCase())) {
            queue.push({ domain: childParsed.redirectDomain, depth: current.depth + 1 });
        }
    }

    const exceeds10LookupLimit = totalRecursiveLookups > 10;
    if (exceeds10LookupLimit) {
        warnings.push(`SPF requires ${totalRecursiveLookups} recursive DNS lookups, exceeding RFC 7208 limit of 10 (causes PermError).`);
    }
    if (usesDeprecatedPtr) {
        warnings.push('SPF uses deprecated `ptr` mechanism (RFC 7208 discourages ptr).');
    }
    if (rootParsed.policy === 'pass_all') {
        warnings.push('SPF ends with `+all`, allowing ANY server on the internet to spoof this domain.');
    } else if (rootParsed.policy === 'neutral' || rootParsed.policy === 'implicit_neutral') {
        warnings.push('SPF policy is neutral (`?all` or omitted); receivers will not reject spoofed senders.');
    }

    const valid = rootParsed.isValidSyntax && !multipleSpfRecords && !exceeds10LookupLimit && rootParsed.policy !== 'pass_all';

    return {
        found: true,
        valid,
        record: rootRaw,
        multipleSpfRecords,
        policy: rootParsed.policy,
        directLookups: rootParsed.directLookups,
        totalRecursiveLookups,
        exceeds10LookupLimit,
        includes: allIncludes,
        ip4Count: rootParsed.ip4Count,
        ip6Count: rootParsed.ip6Count,
        usesDeprecatedPtr,
        warnings,
    };
}

/**
 * Parses a DMARC TXT record (_dmarc.<domain>) per RFC 7489.
 */
export function parseDmarcRecord(raw) {
    if (!raw || typeof raw !== 'string') {
        return {
            found: false,
            valid: false,
            record: null,
            policy: 'missing',
            subdomainPolicy: null,
            pct: null,
            adkim: null,
            aspf: null,
            rua: [],
            ruf: [],
            enforced: false,
        };
    }

    const trimmed = raw.trim();
    if (!/^v=DMARC1\b/i.test(trimmed)) {
        return {
            found: false,
            valid: false,
            record: trimmed,
            policy: 'invalid',
            subdomainPolicy: null,
            pct: null,
            adkim: null,
            aspf: null,
            rua: [],
            ruf: [],
            enforced: false,
        };
    }

    const tags = {};
    for (const part of trimmed.split(';')) {
        const idx = part.indexOf('=');
        if (idx === -1) continue;
        const k = part.slice(0, idx).trim().toLowerCase();
        const v = part.slice(idx + 1).trim();
        if (k) tags[k] = v;
    }

    const policy = (tags.p || 'missing').toLowerCase();
    const subdomainPolicy = tags.sp ? tags.sp.toLowerCase() : null;
    const pct = tags.pct !== undefined && !Number.isNaN(Number(tags.pct)) ? Number(tags.pct) : 100;
    const rua = tags.rua ? tags.rua.split(',').map((s) => s.trim()).filter(Boolean) : [];
    const ruf = tags.ruf ? tags.ruf.split(',').map((s) => s.trim()).filter(Boolean) : [];
    const validPolicies = new Set(['none', 'quarantine', 'reject']);
    const valid = validPolicies.has(policy);
    const enforced = (policy === 'reject' || policy === 'quarantine') && pct > 0;

    return {
        found: true,
        valid,
        record: trimmed,
        policy,
        subdomainPolicy,
        pct,
        adkim: tags.adkim ? tags.adkim.toLowerCase() : 'r',
        aspf: tags.aspf ? tags.aspf.toLowerCase() : 'r',
        rua,
        ruf,
        enforced,
    };
}

function isLikelyDkimTxt(txt) {
    const lower = String(txt || '').toLowerCase();
    return lower.includes('v=dkim1') || /\bp=[a-z0-9+/=]{16,}/i.test(txt) || lower.includes('k=rsa') || lower.includes('k=ed25519');
}

function isLikelyDkimCname(target) {
    const lower = String(target || '').toLowerCase();
    return lower.includes('domainkey') || lower.includes('dkim') || lower.includes('sendgrid') || lower.includes('hubspot') || lower.includes('mcsv.net') || lower.includes('mailgun');
}

/**
 * Runs complete DNS, Email Authentication, CAA, MTA-STS, TLS-RPT, BIMI, and DNSSEC audit for a target.
 */
export async function probeDnsAndEmail(target, options = {}) {
    const {
        timeoutMs = 10000,
        checkEmailAuth = true,
        checkDnssec = true,
        customDkimSelectors = [],
        allowPrivateHosts = false,
        userAgent = 'Mozilla/5.0 (compatible; DomainSecurityAuditor/1.0; +https://apify.com)',
    } = options;

    const resolver = new Resolver({ timeout: Math.min(timeoutMs, 5000), tries: 2 });
    const host = target.domain;
    const apex = target.apexDomain || host;

    const resolveTxtFlat = async (name) => {
        const rows = await resolver.resolveTxt(name);
        return rows.map((chunks) => chunks.join(''));
    };

    const [aRes, aaaaRes, nsRes, soaRes, caaRes, mxRes, txtApexRes] = await Promise.allSettled([
        resolver.resolve4(host),
        resolver.resolve6(host),
        resolver.resolveNs(apex),
        resolver.resolveSoa(apex),
        resolver.resolveCaa(apex),
        resolver.resolveMx(apex),
        resolveTxtFlat(apex),
    ]);

    const aRecords = aRes.status === 'fulfilled' ? aRes.value : [];
    const aaaaRecords = aaaaRes.status === 'fulfilled' ? aaaaRes.value : [];
    const nsRecords = nsRes.status === 'fulfilled' ? nsRes.value : [];
    const soaRecord = soaRes.status === 'fulfilled' ? soaRes.value : null;
    const caaRecords = caaRes.status === 'fulfilled' ? caaRes.value : [];
    const mxRecords = mxRes.status === 'fulfilled'
        ? [...mxRes.value].sort((a, b) => a.priority - b.priority)
        : [];
    const apexTxtStrings = txtApexRes.status === 'fulfilled' ? txtApexRes.value : [];

    const dnsProvider = detectDnsProvider(nsRecords);
    const emailProvider = detectEmailProvider(mxRecords);
    const verificationTokens = extractVerificationTokens(apexTxtStrings);

    // DNSSEC check via Cloudflare DNS-over-HTTPS (AD bit)
    let dnssec = { checked: false, enabled: false, status: null };
    if (checkDnssec) {
        const dohRes = await fetchWithRetry(
            `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(apex)}&type=A`,
            {
                timeoutMs: Math.min(timeoutMs, 6000),
                maxRetries: 1,
                maxBytes: 64 * 1024,
                headers: { Accept: 'application/dns-json', 'User-Agent': userAgent },
                allowPrivateHosts,
            },
        );
        if (dohRes.ok && dohRes.body) {
            try {
                const parsed = JSON.parse(dohRes.body);
                dnssec = {
                    checked: true,
                    enabled: parsed.AD === true,
                    status: parsed.Status ?? null,
                };
            } catch {
                dnssec = { checked: false, enabled: false, status: null };
            }
        }
    }

    let emailAuth = {
        checked: false,
        emailProvider,
        mxFound: mxRecords.length > 0,
        mxRecords,
        spf: {
            found: false,
            valid: false,
            record: null,
            multipleSpfRecords: false,
            policy: 'missing',
            directLookups: 0,
            totalRecursiveLookups: 0,
            exceeds10LookupLimit: false,
            includes: [],
            usesDeprecatedPtr: false,
            warnings: [],
        },
        dmarc: parseDmarcRecord(null),
        dkim: {
            found: false,
            selectorsChecked: [],
            selectorsFound: [],
            records: {},
        },
        mtaSts: {
            dnsFound: false,
            policyFound: false,
            mode: null,
            maxAge: null,
            record: null,
        },
        tlsRpt: {
            found: false,
            record: null,
        },
        bimi: {
            found: false,
            record: null,
        },
    };

    if (checkEmailAuth) {
        const selectors = [...new Set([
            ...DEFAULT_DKIM_SELECTORS,
            ...(Array.isArray(customDkimSelectors)
                ? customDkimSelectors.map((s) => String(s || '').trim()).filter(Boolean)
                : []),
        ])].slice(0, 30);

        const [spfResult, dmarcTxtRes, mtaStsDnsRes, tlsRptRes, bimiRes, dkimResults] = await Promise.all([
            evaluateSpfChain(apex, resolveTxtFlat),
            resolveTxtFlat(`_dmarc.${apex}`).catch(() => []),
            resolveTxtFlat(`_mta-sts.${apex}`).catch(() => []),
            resolveTxtFlat(`_smtp._tls.${apex}`).catch(() => []),
            resolveTxtFlat(`default._bimi.${apex}`).catch(() => []),
            Promise.all(
                selectors.map(async (selector) => {
                    const qname = `${selector}._domainkey.${apex}`;
                    const [txtRes, cnameRes] = await Promise.allSettled([
                        resolveTxtFlat(qname),
                        resolver.resolveCname(qname),
                    ]);
                    const txts = txtRes.status === 'fulfilled' ? txtRes.value : [];
                    const cnames = cnameRes.status === 'fulfilled' ? cnameRes.value : [];
                    const matchingTxt = txts.find(isLikelyDkimTxt);
                    const matchingCname = cnames.find(isLikelyDkimCname) || (cnames.length > 0 && matchingTxt ? cnames[0] : null);
                    if (matchingTxt || matchingCname) {
                        return {
                            selector,
                            type: matchingCname ? 'CNAME+TXT' : 'TXT',
                            cname: matchingCname || null,
                            txtPreview: matchingTxt ? matchingTxt.slice(0, 140) : null,
                        };
                    }
                    return null;
                }),
            ),
        ]);

        const dmarcRaw = dmarcTxtRes.find((t) => /^v=DMARC1\b/i.test(t.trim())) || dmarcTxtRes[0] || null;
        const dmarc = parseDmarcRecord(dmarcRaw);

        const dkimHits = dkimResults.filter(Boolean);
        const dkimRecordsMap = {};
        for (const hit of dkimHits) {
            dkimRecordsMap[hit.selector] = hit;
        }

        const mtaStsRecord = mtaStsDnsRes.find((t) => /^v=STSv1\b/i.test(t.trim())) || null;
        let mtaStsPolicyFound = false;
        let mtaStsMode = null;
        let mtaStsMaxAge = null;
        if (mtaStsRecord) {
            const policyRes = await fetchWithRetry(`https://mta-sts.${apex}/.well-known/mta-sts.txt`, {
                timeoutMs: Math.min(timeoutMs, 5000),
                maxRetries: 0,
                maxBytes: 32 * 1024,
                headers: { 'User-Agent': userAgent },
                allowPrivateHosts,
            });
            if (policyRes.ok && policyRes.body && !/<!doctype|<html/i.test(policyRes.body)) {
                mtaStsPolicyFound = true;
                const modeMatch = policyRes.body.match(/^mode\s*:\s*(\S+)/im);
                const ageMatch = policyRes.body.match(/^max_age\s*:\s*(\d+)/im);
                mtaStsMode = modeMatch ? modeMatch[1].toLowerCase() : null;
                mtaStsMaxAge = ageMatch ? Number(ageMatch[1]) : null;
            }
        }

        const tlsRptRecord = tlsRptRes.find((t) => /^v=TLSRPTv1\b/i.test(t.trim())) || null;
        const bimiRecord = bimiRes.find((t) => /^v=BIMI1\b/i.test(t.trim())) || null;

        emailAuth = {
            checked: true,
            emailProvider,
            mxFound: mxRecords.length > 0,
            mxRecords,
            spf: spfResult,
            dmarc,
            dkim: {
                found: dkimHits.length > 0,
                selectorsChecked: selectors,
                selectorsFound: dkimHits.map((h) => h.selector),
                records: dkimRecordsMap,
            },
            mtaSts: {
                dnsFound: Boolean(mtaStsRecord),
                policyFound: mtaStsPolicyFound,
                mode: mtaStsMode,
                maxAge: mtaStsMaxAge,
                record: mtaStsRecord,
            },
            tlsRpt: {
                found: Boolean(tlsRptRecord),
                record: tlsRptRecord,
            },
            bimi: {
                found: Boolean(bimiRecord),
                record: bimiRecord,
            },
        };
    }

    const caaIssuers = [...new Set(
        caaRecords
            .map((r) => r.issue || r.issuewild)
            .filter(Boolean)
            .map((v) => String(v).split(';')[0].trim()),
    )];

    return {
        domain: host,
        apexDomain: apex,
        resolved: aRecords.length > 0 || aaaaRecords.length > 0 || nsRecords.length > 0 || mxRecords.length > 0,
        aRecords,
        aaaaRecords,
        ipv6Supported: aaaaRecords.length > 0,
        nsRecords,
        nsCount: nsRecords.length,
        dnsProvider,
        soaPrimaryNs: soaRecord?.nsname || null,
        caaConfigured: caaRecords.length > 0,
        caaIssuers,
        caaRecords,
        dnssec,
        verificationTokens,
        emailAuth,
    };
}
