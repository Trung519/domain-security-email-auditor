import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Actor, log } from 'apify';
import { collectUniqueTargets } from './url.js';
import { auditDomainSecurity } from './auditor.js';

const PPE_EVENT_NAME = 'domain-audited';

/**
 * Runs a bounded concurrency worker pool over targets while respecting budget stop signals.
 */
async function runWorkerPool(items, concurrency, workerFn, shouldStop) {
    let index = 0;
    const workerCount = Math.min(Math.max(1, concurrency), items.length);

    const workers = Array.from({ length: workerCount }, async () => {
        while (true) {
            if (shouldStop()) return;
            const currentIdx = index;
            index += 1;
            if (currentIdx >= items.length) return;
            await workerFn(items[currentIdx], currentIdx);
        }
    });

    await Promise.all(workers);
}

/**
 * Main Apify Actor execution entrypoint.
 * Exported for testing as well as direct CLI execution.
 */
export async function runActor({ allowPrivateHosts = false, exitProcess = true } = {}) {
    await Actor.init();

    try {
        const input = (await Actor.getInput()) || {};
        const {
            concurrency = 5,
            timeoutMs = 10000,
            maxRetries = 2,
            checkEmailAuth = true,
            checkTls = true,
            checkHttpHeaders = true,
            checkDnssec = true,
            checkRdap = true,
            customDkimSelectors = [],
            userAgent = 'Mozilla/5.0 (compatible; DomainSecurityAuditor/1.0; +https://apify.com)',
        } = input;

        const { targets, rejectedInputs, duplicatesSkipped } = collectUniqueTargets(input, {
            allowPrivateHosts,
        });

        if (rejectedInputs.length > 0) {
            log.warning('Skipped invalid or non-public targets', {
                rejectedCount: rejectedInputs.length,
                sample: rejectedInputs.slice(0, 5),
            });
        }

        if (targets.length === 0) {
            log.warning('No valid targets found in input (`targets` or `startUrls`). Exiting cleanly.');
            await Actor.setValue('AUDIT_SUMMARY', {
                totalTargets: 0,
                auditedCount: 0,
                errorCount: 0,
                chargedCount: 0,
                rejectedInputsCount: rejectedInputs.length,
                duplicatesSkipped,
            });
            await Actor.exit('No valid targets provided in input.', { exit: exitProcess });
            return;
        }

        const chargingManager = Actor.getChargingManager();
        const pricingInfo = chargingManager.getPricingInfo();
        const runId = Actor.getEnv().actorRunId || `local-${Date.now()}`;

        log.info('Starting Domain Security & Email Auth Audit', {
            targetCount: targets.length,
            duplicatesSkipped,
            concurrency,
            pricingModel: pricingInfo.pricingModel || 'LOCAL_FREE',
            isPayPerEvent: pricingInfo.isPayPerEvent,
            maxTotalChargeUsd: Number.isFinite(pricingInfo.maxTotalChargeUsd)
                ? pricingInfo.maxTotalChargeUsd
                : 'unlimited',
        });

        let budgetReached = false;
        let inFlightAudits = 0;
        let auditedCount = 0;
        let errorCount = 0;
        let chargedCount = 0;
        const resultsForSummary = [];

        await runWorkerPool(
            targets,
            concurrency,
            async (target) => {
                if (budgetReached) return;

                const remainingCapacity = chargingManager.calculateMaxEventChargeCountWithinLimit(PPE_EVENT_NAME);
                if (remainingCapacity <= 0 || inFlightAudits >= remainingCapacity) {
                    if (remainingCapacity <= 0) {
                        budgetReached = true;
                        log.warning('Pay-per-event spending limit reached; stopping remaining targets.', {
                            chargedCount,
                        });
                    }
                    return;
                }

                inFlightAudits += 1;
                let result;
                try {
                    result = await auditDomainSecurity(target, {
                        timeoutMs,
                        maxRetries,
                        checkEmailAuth,
                        checkTls,
                        checkHttpHeaders,
                        checkDnssec,
                        checkRdap,
                        customDkimSelectors,
                        userAgent,
                        allowPrivateHosts,
                    });

                    if (result.status === 'error') {
                        errorCount += 1;
                        log.warning('Domain unreachable (not charged)', {
                            domain: result.domain,
                            error: result.error,
                        });
                    } else {
                        auditedCount += 1;
                        try {
                            const chargeRes = await Actor.charge({
                                eventName: PPE_EVENT_NAME,
                                count: 1,
                                idempotencyKey: `sec-audit:${target.dedupeKey}:${runId}`,
                            });
                            chargedCount += chargeRes.chargedCount;
                            if (chargeRes.eventChargeLimitReached) {
                                budgetReached = true;
                                log.warning('Event charge limit reached after billing domain.', {
                                    domain: result.domain,
                                    chargedCount,
                                });
                            }
                        } catch (err) {
                            log.warning('Non-fatal Actor.charge warning', {
                                domain: result.domain,
                                message: err.message,
                            });
                        }
                    }
                } finally {
                    inFlightAudits -= 1;
                }

                await Actor.pushData(result);
                resultsForSummary.push({
                    domain: result.domain,
                    status: result.status,
                    overallScore: result.overallScore,
                    grade: result.grade,
                    riskLevel: result.riskLevel,
                    dmarcPolicy: result.dmarcPolicy,
                    spfPolicy: result.spfPolicy,
                    tlsValid: result.tlsValid,
                    hstsEnabled: result.hstsEnabled,
                });

                log.info('Audited domain security', {
                    domain: result.domain,
                    status: result.status,
                    overallScore: result.overallScore,
                    grade: result.grade,
                    riskLevel: result.riskLevel,
                    durationMs: result.durationMs,
                });
            },
            () => budgetReached,
        );

        const validResults = resultsForSummary.filter((r) => r.status !== 'error');
        const avgScore = validResults.length > 0
            ? Number((validResults.reduce((acc, r) => acc + r.overallScore, 0) / validResults.length).toFixed(1))
            : 0;

        const summary = {
            totalTargets: targets.length,
            auditedCount,
            errorCount,
            chargedCount,
            budgetReached,
            duplicatesSkipped,
            rejectedInputsCount: rejectedInputs.length,
            averageSecurityScore: avgScore,
            dmarcEnforcedCount: validResults.filter((r) => r.dmarcPolicy === 'reject' || r.dmarcPolicy === 'quarantine').length,
            tlsValidCount: validResults.filter((r) => r.tlsValid).length,
            hstsEnabledCount: validResults.filter((r) => r.hstsEnabled).length,
            domains: resultsForSummary,
            completedAt: new Date().toISOString(),
        };

        await Actor.setValue('AUDIT_SUMMARY', summary);
        log.info('Domain Security & Email Auth Audit finished', {
            auditedCount,
            errorCount,
            chargedCount,
            averageSecurityScore: avgScore,
        });

        await Actor.exit(
            `Audited ${auditedCount}/${targets.length} domains (avg security score: ${avgScore}, errors: ${errorCount})`,
            { exit: exitProcess },
        );
    } catch (err) {
        log.exception(err, 'Actor execution failed');
        await Actor.fail(err.message, { exit: exitProcess });
    }
}

function isExecutedDirectly() {
    if (!process.argv[1]) return false;
    try {
        return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
    } catch {
        return false;
    }
}

if (isExecutedDirectly()) {
    await runActor();
}
