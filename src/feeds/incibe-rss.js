/**
 * @fileoverview Parser y conector RSS de avisos de alerta temprana de INCIBE-CERT (España).
 */

const { fetchCached, fetchWithTimeout } = require('./cache-store');
const { stripHtmlSafe, decodeBasicEntities, isSafeHttpUrl } = require('../utils/security');

const INCIBE_RSS_URL = 'https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed';
const TTL_MS = 60 * 60 * 1000;

function extractTag(block, tagName) {
    const regex = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tagName}>`, 'i');
    const match = block.match(regex);
    if (!match) return '';
    return match[1].replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/i, '$1').trim();
}

function parseIncibeRss(xmlText) {
    if (!xmlText || typeof xmlText !== 'string') return [];
    const items = [];
    const itemMatches = xmlText.match(/<item>[\s\S]*?<\/item>/gi) || [];

    for (const block of itemMatches) {
        const title = decodeBasicEntities(extractTag(block, 'title')).trim();
        const rawLink = decodeBasicEntities(extractTag(block, 'link')).trim();
        const link = isSafeHttpUrl(rawLink) ? rawLink : '';
        const pubDate = decodeBasicEntities(extractTag(block, 'pubDate')).trim();
        const guid = decodeBasicEntities(extractTag(block, 'guid')).trim() || link || title;
        const rawDesc = extractTag(block, 'description');
        const description = stripHtmlSafe(rawDesc);

        if (!title) continue;
        items.push({
            guid,
            title,
            link,
            pubDate,
            description: description.length > 360 ? `${description.slice(0, 357)}...` : description
        });
    }

    return items;
}

async function fetchIncibeAlerts({ force = false, cacheDir } = {}) {
    return fetchCached(
        'incibe-alerts',
        async () => {
            const res = await fetchWithTimeout(INCIBE_RSS_URL, { timeoutMs: 15000 });
            const xml = await res.text();
            return parseIncibeRss(xml);
        },
        { force, cacheDir, ttlMs: TTL_MS }
    );
}

module.exports = {
    INCIBE_RSS_URL,
    parseIncibeRss,
    fetchIncibeAlerts
};
