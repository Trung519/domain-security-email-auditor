const SEVERITY_ORDER = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
};

function computeGrade(score) {
    if (score >= 95) return 'A+';
    if (score >= 88) return 'A';
    if (score >= 75) return 'B';
    if (score >= 60) return 'C';
    if (score >= 45) return 'D';
    return 'F';
}

function computeRiskLevel(score, criticalCount, highCount) {
    if (criticalCount > 0 || score < 45) return 'Critical';
    if (highCount >= 2 || score < 65) return 'High';
    if (highCount === 1 || score < 85) return 'Moderate';
    return 'Low';
}

/**
 * Scores a domain security & email authentication audit across 5 pillars (100 points total).
 * If optional modules are disabled, total score scales cleanly across enabled modules.
 */
export function scoreSecurityAudit({ dns, tls, httpSec, rdap }) {
    const recommendations = [];
    const addRec = (severity, pillar, issue, recommendation) => {
        recommendations.push({ severity, pillar, issue, recommendation });
    };

    let maxEnabled = 0;

    // 1. Email Authentication & Deliverability (30 pts)
    let emailAuthScore = 0;
    if (dns?.emailAuth?.checked) {
        maxEnabled += 30;
        const { spf, dmarc, dkim, mxFound, mtaSts, tlsRpt, bimi } = dns.emailAuth;

        // SPF (10 pts)
        if (!spf.found) {
            addRec('high', 'email_auth', 'Missing SPF TXT record', 'Publish a `v=spf1` TXT record on the apex domain ending with `-all` or `~all` to authorize outbound mail servers.');
        } else {
            if (spf.multipleSpfRecords) {
                addRec('critical', 'email_auth', 'Multiple SPF TXT records detected', 'Merge all `v=spf1` records into a single TXT record; multiple SPF records cause RFC 7208 PermError delivery failures.');
            } else {
                emailAuthScore += 4;
            }
            if (spf.exceeds10LookupLimit) {
                addRec('high', 'email_auth', `SPF exceeds RFC 10-DNS-lookup limit (${spf.totalRecursiveLookups} lookups)`, 'Flatten or prune nested `include:` mechanisms so recursive SPF resolution stays at <=10 DNS lookups.');
            } else {
                emailAuthScore += 3;
            }
            if (spf.policy === 'hardfail') {
                emailAuthScore += 3;
            } else if (spf.policy === 'softfail') {
                emailAuthScore += 2;
                addRec('low', 'email_auth', 'SPF uses softfail (~all)', 'Consider tightening SPF policy from `~all` to `-all` once all legitimate mail senders are verified.');
            } else if (spf.policy === 'pass_all') {
                addRec('critical', 'email_auth', 'SPF ends with +all (open spoofing)', 'Replace `+all` with `-all` or `~all` immediately; `+all` allows any host to send mail on your domain.');
            } else {
                addRec('medium', 'email_auth', `Weak SPF qualifier (${spf.policy})`, 'Update SPF terminator to `-all` (hardfail) or `~all` (softfail).');
            }
        }

        // DMARC (12 pts)
        if (!dmarc.found || !dmarc.valid) {
            addRec('critical', 'email_auth', 'Missing DMARC record (_dmarc)', 'Publish `_dmarc.<domain>` TXT with `v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>` and ramp toward `p=reject`.');
        } else {
            emailAuthScore += 5;
            if (dmarc.policy === 'reject' && dmarc.pct >= 100) {
                emailAuthScore += 5;
            } else if (dmarc.policy === 'quarantine' && dmarc.pct > 0) {
                emailAuthScore += 4;
                addRec('low', 'email_auth', `DMARC is set to quarantine (pct=${dmarc.pct})`, 'Promote DMARC policy from `p=quarantine` to `p=reject; pct=100` for full anti-spoofing enforcement.');
            } else {
                addRec('high', 'email_auth', `DMARC is monitoring-only (p=${dmarc.policy}, pct=${dmarc.pct})`, 'Upgrade DMARC policy from `p=none` to `p=quarantine` or `p=reject` after reviewing aggregate reports.');
            }
            if (dmarc.rua.length > 0) {
                emailAuthScore += 2;
            } else {
                addRec('low', 'email_auth', 'DMARC lacks aggregate reporting address (rua=)', 'Add `rua=mailto:dmarc-reports@<domain>` to `_dmarc` to receive visibility into spoofing and delivery failures.');
            }
        }

        // DKIM (4 pts)
        if (dkim.found) {
            emailAuthScore += 4;
        } else {
            addRec('medium', 'email_auth', 'No standard DKIM selector found', 'Verify DKIM signing is enabled on your mail provider and publish the public key at `<selector>._domainkey.<domain>`.');
        }

        // MX + Transport / Brand security (4 pts)
        if (mxFound) emailAuthScore += 2;
        if (mtaSts.dnsFound && mtaSts.policyFound && mtaSts.mode === 'enforce') {
            emailAuthScore += 1;
        } else if (mxFound) {
            addRec('low', 'email_auth', 'MTA-STS not enforced', 'Publish `_mta-sts.<domain>` and `https://mta-sts.<domain>/.well-known/mta-sts.txt` with `mode: enforce` to mandate TLS for inbound mail.');
        }
        if (tlsRpt.found || bimi.found) {
            emailAuthScore += 1;
        }
    }

    // 2. SSL/TLS & Transport Security (25 pts)
    let tlsScore = 0;
    if (tls?.checked) {
        maxEnabled += 25;
        if (!tls.connected || !tls.hasCertificate) {
            addRec('critical', 'tls', 'HTTPS/TLS handshake failed on port 443', `Serve a valid TLS certificate on port 443 (${tls.error || 'connection failed'}).`);
        } else {
            if (tls.authorized) {
                tlsScore += 10;
            } else {
                addRec('critical', 'tls', `Untrusted SSL/TLS certificate chain (${tls.authorizationError || 'invalid CA'})`, 'Install a complete intermediate + leaf certificate chain signed by a publicly trusted Certificate Authority.');
            }

            if (tls.hostnameMatchesCert) {
                tlsScore += 3;
            } else {
                addRec('critical', 'tls', 'TLS certificate hostname mismatch', `Ensure the certificate SAN list covers ${dns?.domain || 'the audited hostname'}.`);
            }

            if (tls.isExpired) {
                addRec('critical', 'tls', 'SSL/TLS certificate is EXPIRED', 'Renew and deploy a valid TLS certificate immediately.');
            } else if (tls.daysRemaining !== null && tls.daysRemaining <= 14) {
                tlsScore += 1;
                addRec('high', 'tls', `TLS certificate expires in ${tls.daysRemaining} days`, 'Renew the TLS certificate immediately and automate ACME renewal.');
            } else if (tls.daysRemaining !== null && tls.daysRemaining <= 30) {
                tlsScore += 2;
                addRec('medium', 'tls', `TLS certificate expires soon (${tls.daysRemaining} days)`, 'Verify automated certificate renewal before expiration.');
            } else {
                tlsScore += 4;
            }

            if (tls.protocol === 'TLSv1.3') {
                tlsScore += 4;
            } else if (tls.protocol === 'TLSv1.2') {
                tlsScore += 3;
                addRec('low', 'tls', 'TLSv1.3 not negotiated (using TLSv1.2)', 'Enable TLS 1.3 on your CDN/load balancer for faster handshakes and stronger forward secrecy.');
            } else {
                addRec('critical', 'tls', `Deprecated TLS protocol (${tls.protocol || 'unknown'})`, 'Disable TLS 1.0/1.1 immediately and enforce TLS 1.2+ / TLS 1.3.');
            }
        }

        if (httpSec?.httpRedirect?.checked) {
            if (httpSec.httpRedirect.redirectsToHttps) {
                tlsScore += 4;
            } else {
                addRec('high', 'tls', 'Plain HTTP does not redirect to HTTPS', 'Configure an immediate HTTP 301/308 redirect from `http://` to `https://`.');
            }
        }
    }

    // 3. HTTP Security Headers & Cookie Hardening (25 pts)
    let headersScore = 0;
    if (httpSec?.https?.checked) {
        maxEnabled += 25;
        const hs = httpSec.https;
        if (!hs.reachable) {
            addRec('high', 'http_headers', 'HTTPS homepage unreachable for header audit', `Fix HTTPS response availability (${hs.error || 'no response'}).`);
        } else {
            // HSTS (6 pts)
            if (hs.hsts.present) {
                headersScore += 4;
                if (hs.hsts.strong && hs.hsts.includeSubDomains) {
                    headersScore += 2;
                } else {
                    addRec('low', 'http_headers', 'HSTS header can be strengthened', 'Set `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.');
                }
            } else {
                addRec('high', 'http_headers', 'Missing Strict-Transport-Security (HSTS) header', 'Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to prevent SSL-stripping attacks.');
            }

            // CSP (6 pts)
            if (hs.csp.present) {
                headersScore += 4;
                if (!hs.csp.hasUnsafeInline && !hs.csp.hasUnsafeEval && !hs.csp.hasWildcardSource) {
                    headersScore += 2;
                } else {
                    addRec('medium', 'http_headers', 'Content-Security-Policy allows unsafe-inline/unsafe-eval or wildcard *', 'Tighten CSP using nonces/hashes instead of `unsafe-inline`, `unsafe-eval`, or `*`.');
                }
            } else {
                addRec('medium', 'http_headers', 'Missing Content-Security-Policy (CSP) header', 'Deploy a `Content-Security-Policy` header to mitigate XSS and unauthorized script injection.');
            }

            // Clickjacking (4 pts)
            if (hs.clickjackingProtected) {
                headersScore += 4;
            } else {
                addRec('medium', 'http_headers', 'Missing clickjacking defense (X-Frame-Options / CSP frame-ancestors)', 'Add `X-Frame-Options: DENY` (or `SAMEORIGIN`) and/or CSP `frame-ancestors`.');
            }

            // nosniff (3 pts)
            if (hs.nosniffEnabled) {
                headersScore += 3;
            } else {
                addRec('medium', 'http_headers', 'Missing X-Content-Type-Options: nosniff', 'Set `X-Content-Type-Options: nosniff` to stop MIME-sniffing vulnerabilities.');
            }

            // Referrer-Policy (2 pts)
            if (hs.referrerPolicy) {
                headersScore += 2;
            } else {
                addRec('low', 'http_headers', 'Missing Referrer-Policy header', 'Add `Referrer-Policy: strict-origin-when-cross-origin` to avoid leaking URL paths to third parties.');
            }

            // Permissions-Policy (2 pts)
            if (hs.permissionsPolicy) {
                headersScore += 2;
            } else {
                addRec('low', 'http_headers', 'Missing Permissions-Policy header', 'Add a `Permissions-Policy` header disabling unused browser APIs (camera, microphone, geolocation).');
            }

            // Cookies + CORS (2 pts)
            if (hs.cookieAudit.insecureCount === 0) {
                headersScore += 1;
            } else {
                addRec('medium', 'http_headers', `${hs.cookieAudit.insecureCount} cookie(s) missing Secure or SameSite attribute`, 'Ensure all `Set-Cookie` headers include `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`).');
            }
            if (!hs.unsafeCors) {
                headersScore += 1;
            } else {
                addRec('critical', 'http_headers', 'Dangerous CORS policy: Allow-Origin: * with Allow-Credentials: true', 'Never pair `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`; restrict explicit trusted origins.');
            }
        }
    }

    // 4. DNS Infrastructure & Domain Hygiene (10 pts)
    let dnsScore = 0;
    maxEnabled += 10;
    if (dns.nsCount >= 2) {
        dnsScore += 3;
    } else {
        addRec('medium', 'dns', `Low nameserver redundancy (${dns.nsCount} NS record)`, 'Configure at least 2 geographically distributed authoritative NS records.');
    }

    if (dns.caaConfigured) {
        dnsScore += 3;
    } else {
        addRec('medium', 'dns', 'Missing DNS CAA record', 'Publish DNS `CAA` records restricting which Certificate Authorities can issue certificates for your domain.');
    }

    if (dns.dnssec?.checked) {
        if (dns.dnssec.enabled) {
            dnsScore += 2;
        } else {
            addRec('low', 'dns', 'DNSSEC is not enabled', 'Enable DNSSEC at your DNS provider and publish DS records at your registrar to prevent DNS spoofing.');
        }
    } else {
        dnsScore += 1; // Neutral credit if DoH check skipped/unavailable
    }

    if (dns.ipv6Supported || rdap?.transferLockEnabled) {
        dnsScore += 2;
    } else if (rdap?.available && !rdap.transferLockEnabled) {
        addRec('medium', 'dns', 'Registrar transfer lock (clientTransferProhibited) not detected', 'Enable Registrar Transfer Lock in your domain registrar to defend against domain hijacking.');
    }

    if (rdap?.available && rdap.daysUntilExpiry !== null && rdap.daysUntilExpiry <= 30) {
        addRec('high', 'dns', `Domain registration expires in ${rdap.daysUntilExpiry} days (${rdap.expirationDate})`, 'Renew the domain registration immediately and enable auto-renew.');
    }

    // 5. Security Disclosure & Attack-Surface Hygiene (10 pts)
    let hygieneScore = 0;
    if (httpSec?.https?.checked) {
        maxEnabled += 10;
        if (httpSec.securityTxt?.found && !httpSec.securityTxt.isExpired) {
            hygieneScore += 4;
        } else if (httpSec.securityTxt?.found && httpSec.securityTxt.isExpired) {
            hygieneScore += 2;
            addRec('low', 'hygiene', '/.well-known/security.txt Expires date is in the past', 'Update the `Expires:` timestamp in `/.well-known/security.txt` per RFC 9116.');
        } else {
            addRec('low', 'hygiene', 'Missing /.well-known/security.txt (RFC 9116)', 'Publish `/.well-known/security.txt` with a security contact and expiration timestamp for responsible vulnerability disclosure.');
        }

        if (httpSec.https.reachable) {
            if (!httpSec.https.mixedContentRisk) {
                hygieneScore += 2;
            } else {
                addRec('high', 'hygiene', 'Mixed-content insecure http:// script or form action detected on HTTPS page', 'Upgrade all `<script src>` and `<form action>` URLs to `https://`.');
            }

            if (!httpSec.https.exposesServerVersion) {
                hygieneScore += 2;
            } else {
                addRec('low', 'hygiene', `Server/framework version exposed (${httpSec.https.xPoweredBy || httpSec.https.serverHeader})`, 'Strip `X-Powered-By` and minor version strings from `Server` headers.');
            }

            if (httpSec.https.coop || httpSec.https.corp) {
                hygieneScore += 2;
            } else {
                addRec('low', 'hygiene', 'Missing Cross-Origin isolation headers (COOP / CORP)', 'Add `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy` where compatible.');
            }
        }
    }

    const rawEarned = emailAuthScore + tlsScore + headersScore + dnsScore + hygieneScore;
    const overallScore = maxEnabled > 0
        ? Math.max(0, Math.min(100, Math.round((rawEarned / maxEnabled) * 100)))
        : 0;

    recommendations.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));

    const criticalIssuesCount = recommendations.filter((r) => r.severity === 'critical').length;
    const highIssuesCount = recommendations.filter((r) => r.severity === 'high').length;
    const mediumIssuesCount = recommendations.filter((r) => r.severity === 'medium').length;
    const lowIssuesCount = recommendations.filter((r) => r.severity === 'low').length;

    const grade = computeGrade(overallScore);
    const riskLevel = computeRiskLevel(overallScore, criticalIssuesCount, highIssuesCount);

    return {
        overallScore,
        grade,
        riskLevel,
        categoryScores: {
            emailAuth: emailAuthScore,
            tls: tlsScore,
            headers: headersScore,
            dns: dnsScore,
            hygiene: hygieneScore,
        },
        counts: {
            criticalIssuesCount,
            highIssuesCount,
            mediumIssuesCount,
            lowIssuesCount,
            recommendationsCount: recommendations.length,
        },
        topRecommendation: recommendations[0]
            ? `[${recommendations[0].severity.toUpperCase()}] ${recommendations[0].issue}: ${recommendations[0].recommendation}`
            : null,
        recommendations,
    };
}
