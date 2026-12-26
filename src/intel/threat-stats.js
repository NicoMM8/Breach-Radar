/**
 * @fileoverview Agregación estadística transparente por país y vectores de amenaza
 * a partir exclusivamente de fuentes públicas abiertas.
 */

const regionDisplay = new Intl.DisplayNames(['es'], { type: 'region' });

function isValidIso2(code) {
    const clean = String(code || '').toUpperCase().trim();
    return /^[A-Z]{2}$/.test(clean) && clean !== 'XX';
}

function resolveCountryName(code) {
    try {
        return regionDisplay.of(code) || code;
    } catch {
        return code;
    }
}

function ensureCountryBucket(map, rawCode) {
    const code = String(rawCode || '').toUpperCase().trim();
    if (!isValidIso2(code)) return null;
    if (!map.has(code)) {
        map.set(code, {
            code,
            name: resolveCountryName(code),
            total: 0,
            breakdown: {
                ransomware: 0,
                phishing: 0,
                botnet: 0,
                incibe: 0
            }
        });
    }
    return map.get(code);
}

/**
 * Construye el ranking de países más atacados agregando Ransomware, Phishing,
 * Botnets/C2 y avisos de INCIBE-CERT (España). Excluye códigos inválidos o `INTL`.
 */
function buildCountryRanking({ ransomware = [], phishing = [], botnets = [], incibe = [] } = {}, limit = 12) {
    const map = new Map();

    for (const item of ransomware) {
        const bucket = ensureCountryBucket(map, item?.country);
        if (!bucket) continue;
        bucket.breakdown.ransomware += 1;
        bucket.total += 1;
    }

    for (const item of phishing) {
        const bucket = ensureCountryBucket(map, item?.country);
        if (!bucket) continue;
        bucket.breakdown.phishing += 1;
        bucket.total += 1;
    }

    for (const item of botnets) {
        const bucket = ensureCountryBucket(map, item?.country);
        if (!bucket) continue;
        bucket.breakdown.botnet += 1;
        bucket.total += 1;
    }

    for (const _alert of incibe) {
        const bucket = ensureCountryBucket(map, 'ES');
        if (!bucket) continue;
        bucket.breakdown.incibe += 1;
        bucket.total += 1;
    }

    const allRows = Array.from(map.values()).sort((a, b) => {
        if (b.total !== a.total) return b.total - a.total;
        return a.name.localeCompare(b.name, 'es');
    });

    const totalGeolocated = allRows.reduce((acc, row) => acc + row.total, 0);
    const maxLimit = Math.max(1, Number(limit) || 12);

    const countries = allRows.slice(0, maxLimit).map(row => ({
        code: row.code,
        name: row.name,
        total: row.total,
        sharePct: totalGeolocated > 0 ? Number(((row.total / totalGeolocated) * 100).toFixed(1)) : 0,
        breakdown: row.breakdown
    }));

    return {
        totalGeolocated,
        countries
    };
}

/**
 * Resume la distribución de amenazas por vector con enlaces de acción directa.
 */
function buildThreatVectorSummary({
    ransomware = [],
    phishing = [],
    botnets = [],
    nvdRecent = [],
    kev = [],
    incibeAlerts = [],
    incibeVulns = []
} = {}) {
    const vectors = [
        {
            id: 'ransomware',
            labelEs: 'Ransomware y extorsión',
            descriptionEs: 'Organizaciones reclamadas por grupos de extorsión en el periodo activo.',
            count: ransomware.length,
            sourceLabel: 'Ransomware.live',
            actionTarget: { view: 'radar', radarType: 'ransomware' }
        },
        {
            id: 'phishing',
            labelEs: 'Web y phishing activo',
            descriptionEs: 'URLs fraudulentas activas y desarmadas para inspección segura.',
            count: phishing.length,
            sourceLabel: 'OpenPhish',
            actionTarget: { view: 'radar', radarType: 'phishing' }
        },
        {
            id: 'botnet',
            labelEs: 'Red y botnets / C2',
            descriptionEs: 'Servidores de mando y control asociados a familias de malware activas.',
            count: botnets.length,
            sourceLabel: 'Feodo Tracker',
            actionTarget: { view: 'radar', radarType: 'botnet' }
        },
        {
            id: 'vulnerabilities',
            labelEs: 'Vulnerabilidades recientes (NVD + INCIBE)',
            descriptionEs: `Fallos recién catalogados (${kev.length} en el histórico explotado CISA KEV).`,
            count: nvdRecent.length + incibeVulns.length,
            sourceLabel: 'NVD + INCIBE-CERT',
            actionTarget: { view: 'cves', cveTab: 'incibe-vulns' }
        },
        {
            id: 'incibe',
            labelEs: 'Avisos de alerta temprana (España)',
            descriptionEs: 'Boletines y avisos oficiales emitidos por INCIBE-CERT para España.',
            count: incibeAlerts.length,
            sourceLabel: 'INCIBE-CERT',
            actionTarget: { view: 'radar', radarType: 'incibe' }
        }
    ];

    const total = vectors.reduce((acc, v) => acc + v.count, 0);
    return vectors.map(v => ({
        ...v,
        sharePct: total > 0 ? Number(((v.count / total) * 100).toFixed(1)) : 0
    }));
}

/**
 * Construye una serie cronológica diaria de ataques (últimos `days` días hasta
 * la fecha más reciente presente en `items` o la fecha actual UTC).
 */
function buildDailyTrend(items = [], days = 30) {
    const windowDays = Math.max(2, Number(days) || 30);
    const counts = new Map();
    let maxDateStr = '';

    for (const item of items) {
        const raw = String(item?.attackDate || item?.discovered || '').trim();
        const match = raw.match(/^(\d{4}-\d{2}-\d{2})/);
        if (!match) continue;
        const iso = match[1];
        counts.set(iso, (counts.get(iso) || 0) + 1);
        if (!maxDateStr || iso > maxDateStr) maxDateStr = iso;
    }

    const endDate = maxDateStr
        ? new Date(`${maxDateStr}T00:00:00Z`)
        : new Date(Date.UTC(new Date().getUTCFullYear(), new Date().getUTCMonth(), new Date().getUTCDate()));

    const series = [];
    let total = 0;
    let peak = null;

    for (let i = windowDays - 1; i >= 0; i -= 1) {
        const d = new Date(endDate.getTime() - i * 86400000);
        const iso = d.toISOString().slice(0, 10);
        const label = `${iso.slice(8, 10)}/${iso.slice(5, 7)}`;
        const count = counts.get(iso) || 0;
        const point = { date: iso, label, count };
        series.push(point);
        total += count;
        if (!peak || count > peak.count) peak = point;
    }

    return {
        days: windowDays,
        total,
        peak,
        series
    };
}

module.exports = {
    buildCountryRanking,
    buildThreatVectorSummary,
    buildDailyTrend
};
