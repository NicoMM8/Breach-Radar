/**
 * @fileoverview Conector del catálogo CISA KEV (Known Exploited Vulnerabilities)
 * enriquecido con puntuaciones EPSS de FIRST.org y resumen en español.
 */

const { fetchCached, fetchWithTimeout } = require('./cache-store');

const CISA_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const FIRST_EPSS_URL = 'https://api.first.org/data/v1/epss';
const TTL_MS = 6 * 60 * 60 * 1000;

const NO_PATCH_REGEX = /discontinue|workaround|mitigation|if mitigations are unavailable|end-of-life|no longer supported|eol\b|unpatched/i;

function normalizeKevList(rawJson) {
    const list = Array.isArray(rawJson?.vulnerabilities) ? rawJson.vulnerabilities : [];
    return list
        .map(v => {
            const vendorProject = v.vendorProject || '';
            const product = v.product || '';
            const isKnownRw = String(v.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
            const requiredAction = v.requiredAction || '';
            const requiresMitigationOrNoPatch = NO_PATCH_REGEX.test(requiredAction);
            const patchStatusLabelEs = requiresMitigationOrNoPatch
                ? 'Solo mitigación / sin parche definitivo'
                : 'Actualización del fabricante';
            const dueText = v.dueDate ? ` Plazo de mitigación federal: ${v.dueDate}.` : '';
            const summaryEs = `Fallo explotado activamente en ${vendorProject} ${product}.${isKnownRw ? ' Uso confirmado en campañas de ransomware.' : ''}${dueText}`.replace(/\s+/g, ' ').trim();

            return {
                cveID: v.cveID || '',
                vendorProject,
                product,
                vulnerabilityName: v.vulnerabilityName || '',
                summaryEs,
                dateAdded: v.dateAdded || '',
                dueDate: v.dueDate || '',
                shortDescription: v.shortDescription || '',
                requiredAction,
                requiresMitigationOrNoPatch,
                patchStatusLabelEs,
                knownRansomwareCampaignUse: v.knownRansomwareCampaignUse || 'Unknown',
                ransomwareLabelEs: isKnownRw ? 'Confirmado' : 'Sin confirmar',
                cwes: Array.isArray(v.cwes) ? v.cwes : [],
                epss: null,
                percentile: null
            };
        })
        .sort((a, b) => String(b.dateAdded || '').localeCompare(String(a.dateAdded || '')));
}

async function enrichWithEpss(items, maxItems = 80) {
    const targetIds = items.slice(0, maxItems).map(i => i.cveID).filter(Boolean);
    if (targetIds.length === 0) return items;

    try {
        const res = await fetchWithTimeout(`${FIRST_EPSS_URL}?cve=${encodeURIComponent(targetIds.join(','))}`, {
            timeoutMs: 12000
        });
        const json = await res.json();
        const epssMap = new Map();
        for (const row of (json?.data || [])) {
            if (row?.cve) {
                epssMap.set(row.cve.toUpperCase(), {
                    epss: parseFloat(row.epss),
                    percentile: parseFloat(row.percentile)
                });
            }
        }

        return items.map(item => {
            const match = epssMap.get(String(item.cveID || '').toUpperCase());
            if (!match) return item;
            return {
                ...item,
                epss: Number.isFinite(match.epss) ? match.epss : null,
                percentile: Number.isFinite(match.percentile) ? match.percentile : null
            };
        });
    } catch (err) {
        console.warn(`[EPSS] No se pudo enriquecer EPSS (${err.message}). Se mantiene KEV sin EPSS.`);
        return items;
    }
}

async function fetchCisaKev({ force = false, cacheDir } = {}) {
    return fetchCached(
        'cisa-kev',
        async () => {
            const res = await fetchWithTimeout(CISA_KEV_URL, { timeoutMs: 20000 });
            const raw = await res.json();
            const normalized = normalizeKevList(raw);
            return enrichWithEpss(normalized, 80);
        },
        { force, cacheDir, ttlMs: TTL_MS }
    );
}

module.exports = {
    CISA_KEV_URL,
    FIRST_EPSS_URL,
    NO_PATCH_REGEX,
    normalizeKevList,
    enrichWithEpss,
    fetchCisaKev
};
