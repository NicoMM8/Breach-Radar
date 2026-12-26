/**
 * @fileoverview Conector y parser RSS oficial de vulnerabilidades de INCIBE-CERT (España).
 * Nota: usa `/feed/vulnerabilities` (RSS estándar con `<item>`), no
 * `/incibe-cert/alerta-temprana/vulnerabilidades/feed` (XML Drupal malformado).
 */

const { fetchCached, fetchWithTimeout } = require('./cache-store');
const { stripHtmlSafe, decodeBasicEntities, isSafeHttpUrl } = require('../utils/security');

const INCIBE_VULNS_RSS_URL = 'https://www.incibe.es/feed/vulnerabilities';
const TTL_MS = 60 * 60 * 1000;

function extractTag(block, tagName) {
    const regex = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tagName}>`, 'i');
    const match = block.match(regex);
    if (!match) return '';
    return match[1].replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/i, '$1').trim();
}

function extractDrupalFieldHtml(decodedHtml, fieldClass) {
    const escaped = fieldClass.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const containerRegex = new RegExp(
        `class="[^"]*${escaped}[^"]*"[^>]*>([\\s\\S]*?)(?=<div\\s+class="[^"]*field--name-|<span\\s+class="[^"]*field--name-|$)`,
        'i'
    );
    const match = decodedHtml.match(containerRegex);
    return match ? match[1] : '';
}

function extractDrupalFieldText(decodedHtml, fieldClass) {
    const container = extractDrupalFieldHtml(decodedHtml, fieldClass);
    if (!container) return '';
    const itemMatch = container.match(/class="[^"]*field__item[^"]*"[^>]*>([\s\S]*?)<\/div>/i);
    if (itemMatch) return stripHtmlSafe(itemMatch[1]).trim();
    return stripHtmlSafe(container).trim();
}

function extractDrupalDatetime(decodedHtml, fieldClass) {
    const container = extractDrupalFieldHtml(decodedHtml, fieldClass);
    if (!container) return '';
    const match = container.match(/datetime="(\d{4}-\d{2}-\d{2})"/i);
    return match ? match[1] : '';
}

function extractReferenceUrls(decodedHtml) {
    const container = extractDrupalFieldHtml(decodedHtml, 'field--name-field-vul-referencias');
    if (!container) return [];
    const seen = new Set();
    const urls = [];
    const linkRegex = /href="([^"]+)"/gi;
    let m;
    while ((m = linkRegex.exec(container)) !== null) {
        const candidate = decodeBasicEntities(m[1]).trim();
        if (!isSafeHttpUrl(candidate)) continue;
        if (seen.has(candidate)) continue;
        seen.add(candidate);
        urls.push(candidate);
        if (urls.length >= 8) break;
    }
    return urls;
}

function classifyIncibeSeverity(severityRaw, cvssScore) {
    const raw = String(severityRaw || '').toUpperCase().trim();
    if (raw === 'CRITICAL' || (cvssScore !== null && cvssScore >= 9.0)) {
        return { severity: 'CRITICAL', severityLabel: 'Crítica' };
    }
    if (raw === 'HIGH' || (cvssScore !== null && cvssScore >= 7.0)) {
        return { severity: 'HIGH', severityLabel: 'Alta' };
    }
    if (raw === 'MEDIUM' || raw === 'MODERATE' || (cvssScore !== null && cvssScore >= 4.0)) {
        return { severity: 'MODERATE', severityLabel: 'Moderada' };
    }
    if (raw === 'LOW' || (cvssScore !== null && cvssScore > 0)) {
        return { severity: 'LOW', severityLabel: 'Leve' };
    }
    return { severity: 'UNKNOWN', severityLabel: 'Sin puntuar' };
}

function translateIncibeStatus(rawStatus) {
    const clean = String(rawStatus || '').trim();
    if (!clean) return 'INCIBE-CERT España';
    const upper = clean.toUpperCase();
    if (upper === 'CRITICAL') return 'Gravedad crítica (CVSS 2.0)';
    if (upper === 'HIGH') return 'Gravedad alta (CVSS 2.0)';
    if (upper === 'MEDIUM' || upper === 'MODERATE') return 'Gravedad moderada (CVSS 2.0)';
    if (upper === 'LOW') return 'Gravedad leve (CVSS 2.0)';
    return clean;
}

function toIsoDateFromPubDate(pubDate) {
    if (!pubDate) return '';
    const parsed = new Date(pubDate);
    if (Number.isNaN(parsed.getTime())) return '';
    return parsed.toISOString().slice(0, 10);
}

function parseIncibeVulnsRss(xmlText) {
    if (!xmlText || typeof xmlText !== 'string') return [];
    const items = [];
    const itemMatches = xmlText.match(/<item>[\s\S]*?<\/item>/gi) || [];

    for (const block of itemMatches) {
        const cveID = decodeBasicEntities(extractTag(block, 'title')).trim();
        if (!cveID) continue;

        const rawLink = decodeBasicEntities(extractTag(block, 'link')).trim();
        const link = isSafeHttpUrl(rawLink) ? rawLink : '';
        const pubDate = decodeBasicEntities(extractTag(block, 'pubDate')).trim();
        const guid = decodeBasicEntities(extractTag(block, 'guid')).trim() || link || cveID;
        const rawDesc = extractTag(block, 'description');
        const decodedHtml = decodeBasicEntities(rawDesc);

        const cwe = extractDrupalFieldText(decodedHtml, 'field--name-field-vulnerability-type') || 'Sin CWE';
        const scoreRaw = extractDrupalFieldText(decodedHtml, 'field--name-field-vul-severity-31');
        const parsedScore = parseFloat(String(scoreRaw).replace(',', '.'));
        const cvssScore = Number.isFinite(parsedScore) ? Number(parsedScore.toFixed(1)) : null;

        const cvssVector = extractDrupalFieldText(decodedHtml, 'field--name-field-vul-vector-31') || '';
        const severityRaw = extractDrupalFieldText(decodedHtml, 'field--name-field-vul-severity-txt-31') || '';
        const incibeStatusEs = translateIncibeStatus(
            extractDrupalFieldText(decodedHtml, 'field--name-field-vulnerability-severity-txt')
        );

        const publishedDate = extractDrupalDatetime(decodedHtml, 'field--name-field-vul-publication-date')
            || toIsoDateFromPubDate(pubDate);
        const lastModified = extractDrupalDatetime(decodedHtml, 'field--name-field-vul-last-modification')
            || publishedDate;

        const descriptionOriginal = extractDrupalFieldText(decodedHtml, 'field--name-field-vulnerability-descrip-en') || '';
        const referenceUrls = extractReferenceUrls(decodedHtml);

        const { severity, severityLabel } = classifyIncibeSeverity(severityRaw, cvssScore);
        const scoreText = cvssScore !== null ? ` (CVSS 3.1: ${cvssScore.toFixed(1)})` : '';
        const summaryEs = `Vulnerabilidad registrada por INCIBE-CERT (${cwe}). Gravedad ${severityLabel.toLowerCase()}${scoreText}. Publicada el ${publishedDate || 'fecha reciente'}.`;

        items.push({
            guid,
            cveID,
            link,
            pubDate,
            publishedDate,
            lastModified,
            cwe,
            cvssScore,
            cvssVector,
            severityRaw,
            severity,
            severityLabel,
            incibeStatusEs,
            summaryEs,
            descriptionOriginal,
            referenceUrls
        });
    }

    items.sort((a, b) => {
        const dateCmp = String(b.publishedDate || '').localeCompare(String(a.publishedDate || ''));
        if (dateCmp !== 0) return dateCmp;
        const tA = Date.parse(a.pubDate || '') || 0;
        const tB = Date.parse(b.pubDate || '') || 0;
        return tB - tA;
    });

    return items;
}

async function fetchIncibeVulns({ force = false, cacheDir } = {}) {
    return fetchCached(
        'incibe-vulns',
        async () => {
            const res = await fetchWithTimeout(INCIBE_VULNS_RSS_URL, { timeoutMs: 15000 });
            const xml = await res.text();
            return parseIncibeVulnsRss(xml);
        },
        { force, cacheDir, ttlMs: TTL_MS }
    );
}

module.exports = {
    INCIBE_VULNS_RSS_URL,
    translateIncibeStatus,
    parseIncibeVulnsRss,
    fetchIncibeVulns
};
