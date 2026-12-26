/**
 * @fileoverview Conector del catálogo público de brechas de Have I Been Pwned (`/api/v3/breaches`).
 * Genera resúmenes claros 100% en español a partir de metadatos verificados y conserva
 * la nota original de HIBP únicamente como campo secundario desplegable bajo demanda.
 */

const { fetchCached, fetchWithTimeout } = require('./cache-store');
const { stripHtmlSafe } = require('../utils/security');
const { evaluateBreachSeverity } = require('../intel/severity-engine');
const { resolveSecurityLinks } = require('../intel/password-links');

const HIBP_BREACHES_URL = 'https://haveibeenpwned.com/api/v3/breaches';
const TTL_MS = 6 * 60 * 60 * 1000;

const DATE_ES = new Intl.DateTimeFormat('es-ES', { year: 'numeric', month: 'long', day: 'numeric' });
const REGION_ES = new Intl.DisplayNames(['es'], { type: 'region' });

const CCTLD_COUNTRY = Object.freeze({
    es: 'ES', fr: 'FR', de: 'DE', uk: 'GB', it: 'IT', pt: 'PT', mx: 'MX',
    ar: 'AR', co: 'CO', br: 'BR', cl: 'CL', ca: 'CA', jp: 'JP', au: 'AU',
    nl: 'NL', be: 'BE', ch: 'CH', se: 'SE', pl: 'PL', us: 'US', gov: 'US',
    mil: 'US', ru: 'RU', cn: 'CN', in: 'IN', kr: 'KR', ie: 'IE', at: 'AT',
    dk: 'DK', fi: 'FI', no: 'NO', cz: 'CZ', tr: 'TR', nz: 'NZ', ro: 'RO',
    is: 'IS', ua: 'UA', za: 'ZA', sg: 'SG', hk: 'HK', tw: 'TW', id: 'ID',
    my: 'MY', ph: 'PH', vn: 'VN', th: 'TH', il: 'IL', ae: 'AE', sa: 'SA',
    eg: 'EG', ng: 'NG', pe: 'PE', ve: 'VE', uy: 'UY', ec: 'EC', lk: 'LK'
});

const KNOWN_DOMAIN_COUNTRIES = Object.freeze({
    // España
    'zara.com': 'ES', 'jobandtalent.com': 'ES', 'idcgames.com': 'ES',
    'mobifriends.com': 'ES', 'htcmania.com': 'ES', 'promofarma.com': 'ES',
    'pokemonnegro.com': 'ES', 'phonehouse.es': 'ES',
    // Europa e Internacional
    'taringa.net': 'AR', 'canva.com': 'AU', 'atlassian.com': 'AU',
    'deezer.com': 'FR', 'dailymotion.com': 'FR', 'ovh.com': 'FR', 'ubisoft.com': 'FR',
    'badoo.com': 'GB', 'deliveroo.com': 'GB', 'last.fm': 'GB',
    'wattpad.com': 'CA', 'shopify.com': 'CA', '500px.com': 'CA', 'ashleymadison.com': 'CA',
    'spotify.com': 'SE', 'booking.com': 'NL',
    // Estados Unidos
    'linkedin.com': 'US', 'adobe.com': 'US', 'dropbox.com': 'US', 'twitter.com': 'US',
    'yahoo.com': 'US', 'myspace.com': 'US', 'facebook.com': 'US', 'trello.com': 'US',
    'ticketmaster.com': 'US', 'twitch.tv': 'US', 'epicgames.com': 'US', 'duolingo.com': 'US',
    'zynga.com': 'US', 'equifax.com': 'US', 'marriott.com': 'US', 'uber.com': 'US',
    'doordash.com': 'US', 'robinhood.com': 'US', 'patreon.com': 'US', 'gravatar.com': 'US',
    'kickstarter.com': 'US', 'tumblr.com': 'US', 'imgur.com': 'US', 'quora.com': 'US',
    'disqus.com': 'US', 'vimeo.com': 'US', 'myfitnesspal.com': 'US', 'chegg.com': 'US',
    'evernote.com': 'US', 'lastpass.com': 'US', 'okta.com': 'US', 'strava.com': 'US',
    'hottopic.com': 'US', 'bonobos.com': 'US', 'homechef.com': 'US', 'dave.com': 'US',
    'adt.com': 'US', 'brinkshome.com': 'US', 'ameriprise.com': 'US', 'kemper.com': 'US',
    'sharecare.com': 'US', 'archive.org': 'US'
});

const SUBJECT_COUNTRY_RULES = [
    ['ES', /\b(spanish|spain|madrid|barcelona|valencia|catalonia|bilbao)\b/i],
    ['FR', /\b(french|france|paris)\b/i],
    ['DE', /\b(german|germany|berlin|munich|hamburg|frankfurt)\b/i],
    ['GB', /\b(british|united kingdom|uk-based|\buk\b|england|london|scotland)\b/i],
    ['US', /\b(american|united states|us-based|u\.s\.-based|\bu\.s\.\b|california|new york|texas|florida|chicago)\b/i],
    ['IT', /\b(italian|italy|milan|rome)\b/i],
    ['BR', /\b(brazilian|brazil)\b/i],
    ['MX', /\b(mexican|mexico)\b/i],
    ['AR', /\b(argentinian|argentine|argentina|buenos aires)\b/i],
    ['CO', /\b(colombian|colombia)\b/i],
    ['CL', /\b(chilean|chile)\b/i],
    ['CA', /\b(canadian|canada|toronto|vancouver|montreal)\b/i],
    ['AU', /\b(australian|australia|sydney|melbourne)\b/i],
    ['IN', /\b(indian|india|mumbai|delhi|bengaluru)\b/i],
    ['RU', /\b(russian|russia|moscow)\b/i],
    ['NL', /\b(dutch|netherlands|amsterdam)\b/i],
    ['PL', /\b(polish|poland|warsaw)\b/i],
    ['PT', /\b(portuguese|portugal|lisbon)\b/i],
    ['JP', /\b(japanese|japan|tokyo)\b/i],
    ['SE', /\b(swedish|sweden|stockholm)\b/i],
    ['CH', /\b(swiss|switzerland|zurich)\b/i],
    ['BE', /\b(belgian|belgium|brussels)\b/i],
    ['IE', /\b(irish|ireland|dublin)\b/i],
    ['TR', /\b(turkish|turkey|istanbul)\b/i],
    ['KR', /\b(south korean|korean|korea|seoul)\b/i],
    ['CN', /\b(chinese|china|beijing|shanghai)\b/i],
    ['RO', /\b(romanian|romania)\b/i],
    ['UA', /\b(ukrainian|ukraine)\b/i],
    ['IL', /\b(israeli|israel)\b/i],
    ['SG', /\b(singaporean|singapore)\b/i],
    ['EG', /\b(egyptian|egypt)\b/i],
    ['ZA', /\b(south african|south africa)\b/i],
    ['NZ', /\b(new zealand)\b/i]
];

function formatCountryResult(code) {
    if (!code || code === 'INTL') return { country: 'INTL', countryNameEs: 'Internacional' };
    let name = code;
    try {
        name = REGION_ES.of(code) || code;
    } catch {
        name = code;
    }
    return { country: code, countryNameEs: name };
}

function inferCountryFromDomain(domain) {
    const clean = String(domain || '').toLowerCase().trim();
    if (!clean) return { country: 'INTL', countryNameEs: 'Internacional' };
    const parts = clean.split('.').filter(Boolean);
    const tld = parts[parts.length - 1] || '';
    const code = CCTLD_COUNTRY[tld];
    if (!code) return { country: 'INTL', countryNameEs: 'Internacional' };
    return formatCountryResult(code);
}

function inferCountryFromBreach({ domain, title, name, descriptionOriginal } = {}) {
    // Prioridad 1: ccTLD explícito (evita atribuir al país del atacante)
    const fromTld = inferCountryFromDomain(domain);
    if (fromTld.country !== 'INTL') return fromTld;

    // Prioridad 2: mapa curado de dominios .com/.net/.org con sede conocida
    const cleanDom = String(domain || '').toLowerCase().trim().replace(/^www\./, '');
    if (cleanDom && KNOWN_DOMAIN_COUNTRIES[cleanDom]) {
        return formatCountryResult(KNOWN_DOMAIN_COUNTRIES[cleanDom]);
    }

    // Prioridad 3: sujeto de la primera frase de la descripción (antes de cláusulas de atribución)
    const desc = String(descriptionOriginal || '');
    const firstSentence = desc.split(/\.\s+/)[0] || '';
    const subjectPart = firstSentence.split(/\b(?:attributed to|claimed by|conducted by|performed by|by the)\b/i)[0] || firstSentence;
    const hay = `${title || ''} ${name || ''} ${subjectPart}`;
    for (const [code, rx] of SUBJECT_COUNTRY_RULES) {
        if (rx.test(hay)) return formatCountryResult(code);
    }

    return { country: 'INTL', countryNameEs: 'Internacional' };
}

function formatSpanishDate(dateStr) {
    if (!dateStr) return 'fecha no especificada';
    const d = new Date(`${String(dateStr).slice(0, 10)}T12:00:00Z`);
    if (Number.isNaN(d.getTime())) return String(dateStr).slice(0, 10);
    return DATE_ES.format(d);
}

function buildSpanishSummary({ title, breachDate, pwnCount, classifiedDataClasses, mustChangePassword }) {
    const accountsText = Number(pwnCount || 0).toLocaleString('es-ES');
    const dateText = formatSpanishDate(breachDate);
    const names = (classifiedDataClasses || []).map(dc => dc.es.toLowerCase());

    let dataText = 'metadatos básicos';
    if (names.length === 1) {
        dataText = names[0];
    } else if (names.length === 2) {
        dataText = `${names[0]} y ${names[1]}`;
    } else if (names.length >= 3) {
        const shown = names.slice(0, 3).join(', ');
        const rest = names.length - 3;
        dataText = rest > 0 ? `${shown} y ${rest} categoría${rest === 1 ? '' : 's'} más` : `${names[0]}, ${names[1]} y ${names[2]}`;
    }

    const actionText = mustChangePassword
        ? ' Conviene cambiar la contraseña si tenías cuenta en este servicio.'
        : ' No consta exposición directa de contraseñas.';

    return `Incidente registrado el ${dateText} en ${title}: afectó a ${accountsText} cuentas y expuso ${dataText}.${actionText}`;
}

function normalizeBreach(raw) {
    const dataClasses = Array.isArray(raw?.DataClasses) ? raw.DataClasses : [];
    const evalResult = evaluateBreachSeverity(dataClasses, {
        isStealerLog: Boolean(raw?.IsStealerLog),
        isSensitive: Boolean(raw?.IsSensitive)
    });
    const securityLinks = resolveSecurityLinks(raw?.Domain, raw?.Title || raw?.Name);
    const title = raw?.Title || raw?.Name || 'Sin título';
    const breachDate = raw?.BreachDate || '';
    const pwnCount = Number(raw?.PwnCount) || 0;
    const descriptionOriginal = stripHtmlSafe(raw?.Description || '');
    const { country, countryNameEs } = inferCountryFromBreach({
        domain: raw?.Domain,
        title,
        name: raw?.Name,
        descriptionOriginal
    });
    const summaryEs = buildSpanishSummary({
        title,
        breachDate,
        pwnCount,
        classifiedDataClasses: evalResult.classifiedDataClasses,
        mustChangePassword: evalResult.mustChangePassword
    });

    return {
        name: raw?.Name || '',
        title,
        domain: raw?.Domain || '',
        country,
        countryNameEs,
        breachDate,
        dateEs: formatSpanishDate(breachDate),
        addedDate: raw?.AddedDate || '',
        pwnCount,
        summaryEs,
        description: summaryEs,
        descriptionOriginal,
        dataClasses,
        isVerified: Boolean(raw?.IsVerified),
        isSensitive: Boolean(raw?.IsSensitive),
        isSpamList: Boolean(raw?.IsSpamList),
        isStealerLog: Boolean(raw?.IsStealerLog),
        severity: evalResult.severity,
        severityLabel: evalResult.severityLabel,
        score: evalResult.score,
        mustChangePassword: evalResult.mustChangePassword,
        riskSummary: evalResult.riskSummary,
        classifiedDataClasses: evalResult.classifiedDataClasses,
        recommendations: evalResult.recommendations,
        securityLinks
    };
}

function normalizeBreachesList(rawList) {
    if (!Array.isArray(rawList)) return [];
    return rawList
        .map(normalizeBreach)
        .sort((a, b) => String(b.breachDate || '').localeCompare(String(a.breachDate || '')));
}

async function fetchHibpBreaches({ force = false, cacheDir } = {}) {
    return fetchCached(
        'hibp-breaches',
        async () => {
            const res = await fetchWithTimeout(HIBP_BREACHES_URL, { timeoutMs: 20000 });
            const json = await res.json();
            return normalizeBreachesList(json);
        },
        { force, cacheDir, ttlMs: TTL_MS }
    );
}

module.exports = {
    HIBP_BREACHES_URL,
    formatSpanishDate,
    inferCountryFromDomain,
    inferCountryFromBreach,
    buildSpanishSummary,
    normalizeBreach,
    normalizeBreachesList,
    fetchHibpBreaches
};
