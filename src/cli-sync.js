/**
 * @fileoverview CLI para sincronizar y cachear todos los feeds públicos de Vigía en `data/cache/`.
 */

const { fetchHibpBreaches } = require('./feeds/hibp-breaches');
const { fetchRansomwareFeeds } = require('./feeds/ransomware-live');
const { fetchCisaKev } = require('./feeds/cisa-kev');
const { fetchIncibeAlerts } = require('./feeds/incibe-rss');
const { fetchIncibeVulns } = require('./feeds/incibe-vulns');
const { fetchRecentNvdCves } = require('./feeds/nvd-cves');
const { fetchOpenPhish } = require('./feeds/openphish');
const { fetchFeodoC2 } = require('./feeds/feodo-c2');

async function syncAllFeeds({ force = true, cacheDir } = {}) {
    console.log('[SYNC] Descargando fuentes públicas de Vigía...');
    const [breachesRes, rwRes, kevRes, incibeRes, incibeVulnsRes, nvdRes, phishRes, feodoRes] = await Promise.all([
        fetchHibpBreaches({ force, cacheDir }),
        fetchRansomwareFeeds({ force, cacheDir }),
        fetchCisaKev({ force, cacheDir }),
        fetchIncibeAlerts({ force, cacheDir }),
        fetchIncibeVulns({ force, cacheDir }),
        fetchRecentNvdCves({ force, cacheDir }),
        fetchOpenPhish({ force, cacheDir }),
        fetchFeodoC2({ force, cacheDir })
    ]);

    return {
        syncedAt: new Date().toISOString(),
        hibpBreaches: { count: breachesRes.data.length, source: breachesRes.source },
        ransomwareMonth: rwRes.month,
        ransomwareGlobal: { count: rwRes.global.data.length, source: rwRes.global.source },
        ransomwareEs: { count: rwRes.es.data.length, source: rwRes.es.source },
        cisaKev: {
            count: kevRes.data.length,
            epssEnriched: kevRes.data.filter(k => typeof k.epss === 'number').length,
            noPatchCount: kevRes.data.filter(k => k.requiresMitigationOrNoPatch).length,
            source: kevRes.source
        },
        nvdRecent: {
            count: nvdRes.data.length,
            unpatchedCount: nvdRes.data.filter(c => c.patchStatus !== 'PATCHED').length,
            source: nvdRes.source
        },
        openPhish: { count: phishRes.data.length, source: phishRes.source },
        feodoC2: { count: feodoRes.data.length, source: feodoRes.source },
        incibeAlerts: { count: incibeRes.data.length, source: incibeRes.source },
        incibeVulns: { count: incibeVulnsRes.data.length, source: incibeVulnsRes.source }
    };
}

if (require.main === module) {
    syncAllFeeds({ force: true })
        .then(summary => {
            console.log('[SYNC] Completado:');
            console.log(`  - HIBP Brechas:         ${summary.hibpBreaches.count} (${summary.hibpBreaches.source})`);
            console.log(`  - Ransomware (${summary.ransomwareMonth}): ${summary.ransomwareGlobal.count} (${summary.ransomwareGlobal.source})`);
            console.log(`  - Ransomware España:    ${summary.ransomwareEs.count} (${summary.ransomwareEs.source})`);
            console.log(`  - CISA KEV (+EPSS):     ${summary.cisaKev.count} (${summary.cisaKev.noPatchCount} solo mitigación, ${summary.cisaKev.epssEnriched} EPSS)`);
            console.log(`  - NVD CVEs recientes:   ${summary.nvdRecent.count} (${summary.nvdRecent.unpatchedCount} sin parche confirmado)`);
            console.log(`  - OpenPhish activo:     ${summary.openPhish.count} (${summary.openPhish.source})`);
            console.log(`  - Feodo Botnets/C2:     ${summary.feodoC2.count} (${summary.feodoC2.source})`);
            console.log(`  - INCIBE-CERT RSS:      ${summary.incibeAlerts.count} (${summary.incibeAlerts.source})`);
            console.log(`  - INCIBE-CERT CVEs:     ${summary.incibeVulns.count} (${summary.incibeVulns.source})`);
        })
        .catch(err => {
            console.error('[SYNC] Error:', err.message);
            process.exit(1);
        });
}

module.exports = { syncAllFeeds };
