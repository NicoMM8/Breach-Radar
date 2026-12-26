/**
 * @fileoverview Conector de Ransomware.live v2 con soporte completo por mes y por país,
 * traducción de sectores y países al español y validación estricta de parámetros.
 */

const { fetchCached, fetchWithTimeout } = require('./cache-store');
const { stripHtmlSafe } = require('../utils/security');
const { buildDailyTrend } = require('../intel/threat-stats');

const RW_BASE_URL = 'https://api.ransomware.live/v2';
const RW_GLOBAL_URL = `${RW_BASE_URL}/recentvictims`;
const RW_ES_URL = `${RW_BASE_URL}/countryvictims/ES`;
const TTL_MONTH_MS = 60 * 60 * 1000;
const TTL_COUNTRY_MS = 2 * 60 * 60 * 1000;

const SUPPORTED_COUNTRIES = Object.freeze([
    { code: 'ES', name: 'España' },
    { code: 'US', name: 'Estados Unidos' },
    { code: 'FR', name: 'Francia' },
    { code: 'DE', name: 'Alemania' },
    { code: 'GB', name: 'Reino Unido' },
    { code: 'IT', name: 'Italia' },
    { code: 'PT', name: 'Portugal' },
    { code: 'MX', name: 'México' },
    { code: 'CO', name: 'Colombia' },
    { code: 'AR', name: 'Argentina' },
    { code: 'BR', name: 'Brasil' },
    { code: 'CL', name: 'Chile' },
    { code: 'CA', name: 'Canadá' },
    { code: 'JP', name: 'Japón' },
    { code: 'AU', name: 'Australia' },
    { code: 'NL', name: 'Países Bajos' },
    { code: 'BE', name: 'Bélgica' },
    { code: 'CH', name: 'Suiza' },
    { code: 'SE', name: 'Suecia' },
    { code: 'PL', name: 'Polonia' }
]);

const SECTOR_TRANSLATIONS = Object.freeze({
    'Manufacturing': 'Industria y manufactura',
    'Healthcare': 'Sanidad',
    'Retail & E-Commerce': 'Comercio y e-commerce',
    'Retail': 'Comercio minorista',
    'Education': 'Educación',
    'Energy & Utilities': 'Energía y suministros',
    'Energy': 'Energía',
    'Professional Services': 'Servicios profesionales',
    'Business Services': 'Servicios empresariales',
    'Financial Services': 'Servicios financieros',
    'Hospitality': 'Hostelería y turismo',
    'Transportation': 'Transporte y logística',
    'Transportation & Logistics': 'Transporte y logística',
    'Government & Defense': 'Administración y defensa',
    'Government': 'Administración pública',
    'Technology': 'Tecnología',
    'Agriculture and Food Production': 'Agroalimentación',
    'Construction': 'Construcción',
    'Real Estate': 'Inmobiliario',
    'Media & Entertainment': 'Medios y entretenimiento',
    'Telecommunications': 'Telecomunicaciones',
    'Legal': 'Sector legal',
    'Non-Profit': 'Sin ánimo de lucro',
    'Consumer Services': 'Servicios al consumidor',
    'Other': 'Otros',
    'Not Found': 'Sin clasificar',
    'Unknown': 'Sin clasificar'
});

const regionDisplay = new Intl.DisplayNames(['es'], { type: 'region' });

function getCurrentYearMonth(date = new Date()) {
    const y = date.getUTCFullYear();
    const m = String(date.getUTCMonth() + 1).padStart(2, '0');
    return `${y}-${m}`;
}

function translateSector(rawSector) {
    const clean = String(rawSector || '').trim();
    if (!clean) return 'Sin clasificar';
    if (SECTOR_TRANSLATIONS[clean]) return SECTOR_TRANSLATIONS[clean];
    for (const [en, es] of Object.entries(SECTOR_TRANSLATIONS)) {
        if (clean.toLowerCase() === en.toLowerCase()) return es;
    }
    return clean;
}

function translateCountry(code) {
    const clean = String(code || '').toUpperCase().trim();
    if (!clean || clean === 'XX') return 'Sin confirmar';
    if (/^[A-Z]{2}$/.test(clean)) {
        try {
            return regionDisplay.of(clean) || clean;
        } catch {
            return clean;
        }
    }
    return clean;
}

function normalizeVictim(raw, fallbackCountry = '') {
    const attackDate = raw?.attackdate || raw?.published || raw?.discovered || '';
    const victim = String(raw?.victim || raw?.post_title || raw?.name || 'Sin identificar').trim();
    const group = String(raw?.group || raw?.group_name || 'desconocido').trim();
    const country = String(raw?.country || fallbackCountry || '').toUpperCase().trim();
    const countryNameEs = translateCountry(country);
    const rawActivity = String(raw?.activity || '').trim();
    const activity = translateSector(rawActivity);
    const domain = String(raw?.domain || raw?.website || '').trim();
    const description = stripHtmlSafe(raw?.description || '');
    const dataSize = raw?.data_size ? String(raw.data_size) : null;
    const sizePart = dataSize ? ` · Volumen reclamado: ${dataSize}` : '';
    const domPart = domain ? ` (${domain})` : '';
    const summaryEs = `Incidente atribuido a ${group} en el sector ${activity}${domPart}${sizePart}.`;

    return {
        victim,
        group,
        country,
        countryNameEs,
        activity,
        activityRaw: rawActivity,
        domain,
        attackDate,
        discovered: raw?.discovered || attackDate,
        summaryEs,
        description,
        dataSize,
        attackType: 'ransomware',
        attackTypeLabelEs: 'Ransomware'
    };
}

function summarizeRansomware(items = []) {
    const groups = new Map();
    const sectors = new Map();
    const countries = new Map();

    for (const item of items) {
        const g = item.group || 'desconocido';
        groups.set(g, (groups.get(g) || 0) + 1);
        const s = item.activity || 'Sin clasificar';
        sectors.set(s, (sectors.get(s) || 0) + 1);
        const c = item.countryNameEs || item.country || 'Sin confirmar';
        countries.set(c, (countries.get(c) || 0) + 1);
    }

    const toSorted = (map, limit = 10) => Array.from(map.entries())
        .map(([name, count]) => ({ name, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, limit);

    return {
        total: items.length,
        topGroups: toSorted(groups, 10),
        topSectors: toSorted(sectors, 10),
        topCountries: toSorted(countries, 10),
        dailyTrend: buildDailyTrend(items, 30)
    };
}

function normalizeRansomwareList(rawList, fallbackCountry = '') {
    if (!Array.isArray(rawList)) return [];
    return rawList
        .map(item => normalizeVictim(item, fallbackCountry))
        .sort((a, b) => String(b.attackDate || '').localeCompare(String(a.attackDate || '')));
}

async function fetchRansomwareByCountry(isoCode, { force = false, cacheDir } = {}) {
    const clean = String(isoCode || '').toUpperCase().trim();
    if (!/^[A-Z]{2}$/.test(clean)) {
        throw new Error(`Código ISO-2 de país inválido: "${isoCode}"`);
    }
    const cacheKey = clean === 'ES' ? 'ransomware-es' : `ransomware-country-${clean}`;
    return fetchCached(
        cacheKey,
        async () => {
            const res = await fetchWithTimeout(`${RW_BASE_URL}/countryvictims/${clean}`, { timeoutMs: 18000 });
            return normalizeRansomwareList(await res.json(), clean);
        },
        { force, cacheDir, ttlMs: TTL_COUNTRY_MS }
    );
}

async function fetchRansomwareByMonth(yearMonth, { force = false, cacheDir } = {}) {
    const clean = String(yearMonth || getCurrentYearMonth()).trim();
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(clean)) {
        throw new Error(`Formato de mes inválido (usa YYYY-MM): "${yearMonth}"`);
    }
    const [year, month] = clean.split('-');
    return fetchCached(
        `ransomware-month-${clean}`,
        async () => {
            try {
                const res = await fetchWithTimeout(`${RW_BASE_URL}/victims/${year}/${month}`, { timeoutMs: 20000 });
                const list = normalizeRansomwareList(await res.json());
                if (list.length > 0) return list;
            } catch (err) {
                console.warn(`[RW] Fallo consultando mes ${clean} (${err.message}). Usando recentvictims.`);
            }
            const fb = await fetchWithTimeout(RW_GLOBAL_URL, { timeoutMs: 15000 });
            return normalizeRansomwareList(await fb.json());
        },
        { force, cacheDir, ttlMs: TTL_MONTH_MS }
    );
}

async function fetchRansomwareFeeds({ force = false, cacheDir, month } = {}) {
    const targetMonth = month || getCurrentYearMonth();
    const [globalRes, esRes] = await Promise.all([
        fetchRansomwareByMonth(targetMonth, { force, cacheDir }),
        fetchRansomwareByCountry('ES', { force, cacheDir })
    ]);

    return {
        month: targetMonth,
        global: globalRes,
        es: esRes,
        statsGlobal: summarizeRansomware(globalRes.data),
        statsEs: summarizeRansomware(esRes.data)
    };
}

module.exports = {
    RW_GLOBAL_URL,
    RW_ES_URL,
    SUPPORTED_COUNTRIES,
    getCurrentYearMonth,
    translateSector,
    translateCountry,
    normalizeVictim,
    normalizeRansomwareList,
    summarizeRansomware,
    fetchRansomwareByCountry,
    fetchRansomwareByMonth,
    fetchRansomwareFeeds
};
