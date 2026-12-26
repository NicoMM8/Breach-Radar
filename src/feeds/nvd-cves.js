/**
 * @fileoverview Conector de CVEs recién descubiertas vía NVD API v2.0 (últimos 7 días),
 * con clasificación transparente de estado de parche (`PATCHED` / `UNPATCHED` / `ANALYZING`)
 * y respaldo automático a CIRCL si NVD aplica límite de peticiones.
 */

const { fetchCached, fetchWithTimeout } = require('./cache-store');

const NVD_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const CIRCL_FALLBACK_URL = 'https://cve.circl.lu/api/last/100';
const TTL_MS = 2 * 60 * 60 * 1000;

const VULN_STATUS_ES = Object.freeze({
    'Analyzed': 'Analizada',
    'Modified': 'Modificada',
    'Awaiting Analysis': 'En análisis',
    'Undergoing Analysis': 'En análisis',
    'Received': 'Recibida',
    'Deferred': 'Diferida',
    'Rejected': 'Rechazada'
});

const SEVERITY_LABELS_ES = Object.freeze({
    CRITICAL: 'Crítica',
    HIGH: 'Alta',
    MODERATE: 'Moderada',
    LOW: 'Leve',
    UNKNOWN: 'Sin puntuar'
});

function normalizeSeverity(rawSeverity, score) {
    const s = String(rawSeverity || '').toUpperCase().trim();
    if (s === 'CRITICAL') return 'CRITICAL';
    if (s === 'HIGH') return 'HIGH';
    if (s === 'MEDIUM' || s === 'MODERATE') return 'MODERATE';
    if (s === 'LOW') return 'LOW';
    if (typeof score === 'number') {
        if (score >= 9.0) return 'CRITICAL';
        if (score >= 7.0) return 'HIGH';
        if (score >= 4.0) return 'MODERATE';
        if (score > 0) return 'LOW';
    }
    return 'UNKNOWN';
}

function extractCvss(metrics = {}) {
    const candidates = [
        { key: 'cvssMetricV40', ver: '4.0' },
        { key: 'cvssMetricV31', ver: '3.1' },
        { key: 'cvssMetricV30', ver: '3.0' },
        { key: 'cvssMetricV2', ver: '2.0' }
    ];
    for (const { key, ver } of candidates) {
        const arr = metrics?.[key];
        if (Array.isArray(arr) && arr.length > 0 && arr[0]?.cvssData) {
            const d = arr[0].cvssData;
            const score = typeof d.baseScore === 'number' ? d.baseScore : parseFloat(d.baseScore);
            return {
                cvssScore: Number.isFinite(score) ? score : null,
                cvssVersion: ver,
                rawSeverity: d.baseSeverity || arr[0].baseSeverity || ''
            };
        }
    }
    return { cvssScore: null, cvssVersion: null, rawSeverity: '' };
}

function derivePatchStatus({ vulnStatus, hasPatch, hasExploitRef }) {
    if (hasPatch) {
        return { patchStatus: 'PATCHED', patchStatusLabelEs: 'Parche disponible' };
    }
    const lower = String(vulnStatus || '').toLowerCase();
    if (lower === 'awaiting analysis' || lower === 'undergoing analysis' || lower === 'received') {
        return { patchStatus: 'ANALYZING', patchStatusLabelEs: 'En análisis sin parche' };
    }
    if (hasExploitRef) {
        return { patchStatus: 'UNPATCHED', patchStatusLabelEs: 'Sin parche (con exploit)' };
    }
    return { patchStatus: 'UNPATCHED', patchStatusLabelEs: 'Sin parche confirmado' };
}

function buildNvdSummaryEs({ cveID, cvssScore, severityLabel, cwe, patchStatusLabelEs, esDescription }) {
    if (esDescription) return esDescription;
    const scoreText = typeof cvssScore === 'number' ? `con puntuación CVSS ${cvssScore.toFixed(1)} (${severityLabel})` : 'pendiente de puntuación CVSS';
    const cweText = cwe && cwe !== 'NVD-CWE-noinfo' && cwe !== 'NVD-CWE-Other' ? ` Tipo técnico: ${cwe}.` : '';
    return `Vulnerabilidad ${cveID} ${scoreText}. Estado de corrección: ${patchStatusLabelEs}.${cweText}`;
}

function isSafeHttpUrl(urlStr) {
    try {
        const u = new URL(urlStr);
        return u.protocol === 'https:' || u.protocol === 'http:';
    } catch {
        return false;
    }
}

function normalizeNvdCve(entry) {
    const cve = entry?.cve || entry || {};
    const cveID = String(cve.id || '').trim();
    if (!cveID) return null;

    const vulnStatus = String(cve.vulnStatus || 'Received');
    const vulnStatusEs = VULN_STATUS_ES[vulnStatus] || vulnStatus;
    const { cvssScore, cvssVersion, rawSeverity } = extractCvss(cve.metrics);
    const severity = normalizeSeverity(rawSeverity, cvssScore);
    const severityLabel = SEVERITY_LABELS_ES[severity] || 'Sin puntuar';

    const refs = Array.isArray(cve.references) ? cve.references : [];
    const hasPatch = refs.some(r => Array.isArray(r.tags) && r.tags.some(t => /^patch$/i.test(t)));
    const hasExploitRef = refs.some(r => Array.isArray(r.tags) && r.tags.some(t => /^exploit$/i.test(t)));
    const { patchStatus, patchStatusLabelEs } = derivePatchStatus({ vulnStatus, hasPatch, hasExploitRef });

    const descriptions = Array.isArray(cve.descriptions) ? cve.descriptions : [];
    const esDesc = descriptions.find(d => d.lang === 'es')?.value || '';
    const enDesc = descriptions.find(d => d.lang === 'en')?.value || '';

    const cwe = cve.weaknesses?.[0]?.description?.[0]?.value || '';
    const referenceUrls = refs
        .map(r => String(r.url || '').trim())
        .filter(isSafeHttpUrl)
        .slice(0, 5);

    const summaryEs = buildNvdSummaryEs({
        cveID,
        cvssScore,
        severityLabel,
        cwe,
        patchStatusLabelEs,
        esDescription: esDesc
    });

    return {
        cveID,
        published: cve.published || '',
        lastModified: cve.lastModified || '',
        vulnStatus,
        vulnStatusEs,
        cvssScore,
        cvssVersion,
        severity,
        severityLabel,
        hasPatch,
        hasExploitRef,
        patchStatus,
        patchStatusLabelEs,
        cwe,
        summaryEs,
        descriptionOriginal: enDesc,
        referenceUrls,
        inKev: false
    };
}

function normalizeNvdResponse(rawJson) {
    const list = Array.isArray(rawJson?.vulnerabilities) ? rawJson.vulnerabilities : [];
    return list
        .map(normalizeNvdCve)
        .filter(Boolean)
        .sort((a, b) => String(b.published || '').localeCompare(String(a.published || '')));
}

function normalizeCirclFallback(rawArray) {
    if (!Array.isArray(rawArray)) return [];
    return rawArray
        .map(item => {
            const cveID = String(item?.id || '').trim();
            if (!cveID) return null;
            return {
                cveID,
                published: item.published || '',
                lastModified: item.modified || item.published || '',
                vulnStatus: 'Received',
                vulnStatusEs: 'Recibida',
                cvssScore: null,
                cvssVersion: null,
                severity: 'UNKNOWN',
                severityLabel: 'Sin puntuar',
                hasPatch: false,
                hasExploitRef: false,
                patchStatus: 'ANALYZING',
                patchStatusLabelEs: 'En análisis sin parche',
                cwe: '',
                summaryEs: `Vulnerabilidad ${cveID} registrada recientemente (respaldo CIRCL). Pendiente de análisis y confirmación de parche.`,
                descriptionOriginal: String(item.details || ''),
                referenceUrls: Array.isArray(item.references)
                    ? item.references.map(r => (typeof r === 'string' ? r : r?.url || '')).filter(isSafeHttpUrl).slice(0, 4)
                    : [],
                inKev: false
            };
        })
        .filter(Boolean)
        .sort((a, b) => String(b.published || '').localeCompare(String(a.published || '')));
}

function computeTailStartIndex(totalResults, pageSize = 200) {
    const total = Number(totalResults) || 0;
    const size = Math.max(1, Number(pageSize) || 200);
    return Math.max(0, total - size);
}

async function fetchRecentNvdCves({ force = false, cacheDir, days = 7, pageSize = 200 } = {}) {
    return fetchCached(
        'nvd-recent',
        async () => {
            const end = new Date();
            const start = new Date(end.getTime() - days * 24 * 60 * 60 * 1000);
            const fmt = (d) => d.toISOString().replace(/\.\d{3}Z$/, '.000');
            const baseUrl = `${NVD_API_URL}?pubStartDate=${encodeURIComponent(fmt(start))}&pubEndDate=${encodeURIComponent(fmt(end))}`;

            try {
                // NVD devuelve las CVEs en orden ascendente: leemos totalResults y saltamos al final
                const headRes = await fetchWithTimeout(`${baseUrl}&resultsPerPage=1`, { timeoutMs: 18000 });
                const headJson = await headRes.json();
                const startIndex = computeTailStartIndex(headJson?.totalResults, pageSize);

                const tailRes = await fetchWithTimeout(
                    `${baseUrl}&resultsPerPage=${pageSize}&startIndex=${startIndex}`,
                    { timeoutMs: 20000 }
                );
                const raw = await tailRes.json();
                return normalizeNvdResponse(raw);
            } catch (err) {
                console.warn(`[NVD] Fallo consultando NVD (${err.message}). Probando respaldo CIRCL...`);
                const fb = await fetchWithTimeout(CIRCL_FALLBACK_URL, { timeoutMs: 15000 });
                return normalizeCirclFallback(await fb.json());
            }
        },
        { force, cacheDir, ttlMs: TTL_MS }
    );
}

module.exports = {
    NVD_API_URL,
    computeTailStartIndex,
    normalizeNvdCve,
    normalizeNvdResponse,
    normalizeCirclFallback,
    fetchRecentNvdCves
};
