/**
 * @fileoverview Conector de campañas activas de phishing (OpenPhish feed público).
 * Todas las URLs se desarman (`hxxps://` y `[.]`) antes de devolverse para evitar
 * clics accidentales sobre sitios maliciosos activos.
 */

const { fetchCached, fetchWithTimeout } = require('./cache-store');

const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
const TTL_MS = 60 * 60 * 1000;

const regionDisplay = new Intl.DisplayNames(['es'], { type: 'region' });

const CCTLD_TO_COUNTRY = Object.freeze({
    es: 'ES', fr: 'FR', de: 'DE', uk: 'GB', it: 'IT', pt: 'PT', mx: 'MX',
    ar: 'AR', co: 'CO', br: 'BR', cl: 'CL', ca: 'CA', jp: 'JP', au: 'AU',
    nl: 'NL', be: 'BE', ch: 'CH', se: 'SE', pl: 'PL', us: 'US', ru: 'RU',
    cn: 'CN', in: 'IN', tr: 'TR'
});

const BRAND_PATTERNS = [
    { name: 'Microsoft / Office 365', re: /microsoft|office365|outlook|onedrive|login\.live/i },
    { name: 'PayPal', re: /paypal/i },
    { name: 'Apple / iCloud', re: /apple|icloud/i },
    { name: 'Amazon', re: /amazon/i },
    { name: 'Google', re: /google|gmail/i },
    { name: 'Meta / Facebook / Instagram', re: /facebook|instagram|meta-/i },
    { name: 'Netflix', re: /netflix/i },
    { name: 'DHL / Correos / Paquetería', re: /dhl|correos|fedex|ups|gls|seur|usps/i },
    { name: 'Banca / Pagos', re: /santander|bbva|caixabank|chase|wellsfargo|bank|bancolombia|banamex|revolut|stripe/i },
    { name: 'Adobe', re: /adobe/i },
    { name: 'Steam / Gaming', re: /steam|roblox|epicgames|discord/i },
    { name: 'Cripto', re: /binance|coinbase|metamask|ledger|trezor|crypto/i },
    { name: 'DocuSign', re: /docusign/i },
    { name: 'LinkedIn', re: /linkedin/i }
];

function defangUrl(rawUrl) {
    const clean = String(rawUrl || '').trim();
    if (!clean) return '';
    try {
        const parsed = new URL(clean);
        const scheme = parsed.protocol === 'https:' ? 'hxxps' : parsed.protocol === 'http:' ? 'hxxp' : parsed.protocol.replace(':', '');
        const safeHost = parsed.hostname.replace(/\./g, '[.]');
        const pathPart = `${parsed.pathname}${parsed.search}`.slice(0, 80);
        return `${scheme}://${safeHost}${pathPart}`;
    } catch {
        return clean.replace(/^https/i, 'hxxps').replace(/^http/i, 'hxxp').replace(/\./g, '[.]').slice(0, 120);
    }
}

function inferBrand(rawUrl) {
    for (const { name, re } of BRAND_PATTERNS) {
        if (re.test(rawUrl)) return name;
    }
    return 'Genérico / Sin identificar';
}

function inferCountryCodeFromHost(hostname) {
    const parts = String(hostname || '').toLowerCase().split('.').filter(Boolean);
    const tld = parts[parts.length - 1] || '';
    return CCTLD_TO_COUNTRY[tld] || 'INTL';
}

function countryLabelEs(code) {
    if (!code || code === 'INTL') return 'Internacional';
    try {
        return regionDisplay.of(code) || code;
    } catch {
        return code;
    }
}

function parseOpenPhishFeed(text, maxItems = 300) {
    if (!text || typeof text !== 'string') return [];
    const seen = new Set();
    const results = [];

    for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!/^https?:\/\//i.test(trimmed)) continue;
        if (seen.has(trimmed)) continue;
        seen.add(trimmed);

        let domain = '';
        try {
            domain = new URL(trimmed).hostname.toLowerCase();
        } catch {
            continue;
        }

        const country = inferCountryCodeFromHost(domain);
        results.push({
            domain,
            defangedDomain: domain.replace(/\./g, '[.]'),
            defangedUrl: defangUrl(trimmed),
            targetBrand: inferBrand(trimmed),
            country,
            countryNameEs: countryLabelEs(country),
            attackType: 'phishing',
            attackTypeLabelEs: 'Phishing activo'
        });

        if (results.length >= maxItems) break;
    }

    return results;
}

async function fetchOpenPhish({ force = false, cacheDir } = {}) {
    return fetchCached(
        'openphish',
        async () => {
            const res = await fetchWithTimeout(OPENPHISH_FEED_URL, { timeoutMs: 12000 });
            return parseOpenPhishFeed(await res.text(), 300);
        },
        { force, cacheDir, ttlMs: TTL_MS }
    );
}

module.exports = {
    OPENPHISH_FEED_URL,
    defangUrl,
    inferBrand,
    parseOpenPhishFeed,
    fetchOpenPhish
};
