/**
 * @fileoverview Utilidades de seguridad para Breach-Radar: escape HTML, limpieza segura
 * de fragmentos HTML/entidades, prevención de path traversal, CSV seguro y validación SHA-1.
 */

const path = require('path');

const SHA1_PREFIX_REGEX = /^[0-9A-F]{5}$/i;

function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function decodeBasicEntities(str) {
    return String(str)
        .replace(/&nbsp;/gi, ' ')
        .replace(/&amp;/gi, '&')
        .replace(/&lt;/gi, '<')
        .replace(/&gt;/gi, '>')
        .replace(/&quot;/gi, '"')
        .replace(/&#39;|&apos;/gi, "'")
        .replace(/&#(\d+);/g, (_, dec) => {
            const code = parseInt(dec, 10);
            return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
        })
        .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
            const code = parseInt(hex, 16);
            return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
        });
}

/**
 * Convierte descripciones HTML procedentes de feeds externos (HIBP, RSS INCIBE)
 * en texto plano seguro sin etiquetas ni scripts.
 */
function stripHtmlSafe(html) {
    if (!html) return '';
    const decodedFirst = decodeBasicEntities(String(html));
    const withoutBlocks = decodedFirst
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ');
    const withoutTags = withoutBlocks.replace(/<[^>]*>/g, ' ');
    return decodeBasicEntities(withoutTags).replace(/\s+/g, ' ').trim();
}

/**
 * Resuelve una ruta relativa asegurando que no escape fuera de `baseDir`.
 */
function safePathJoin(baseDir, relativePath) {
    const resolvedBase = path.resolve(baseDir);
    if (typeof relativePath !== 'string' || !relativePath.trim()) {
        throw new Error('Invalid path provided to safePathJoin');
    }
    const cleanRel = relativePath.replace(/^\/+/, '');
    const resolvedTarget = path.resolve(resolvedBase, cleanRel);
    const relative = path.relative(resolvedBase, resolvedTarget);
    if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
        throw new Error(`Path traversal detected: "${relativePath}" escapes "${resolvedBase}"`);
    }
    return resolvedTarget;
}

/**
 * Escapa una celda CSV (RFC 4180) y neutraliza inyección de fórmulas de hoja de cálculo.
 */
function sanitizeCsvCell(raw) {
    let str = raw === null || raw === undefined ? '' : String(raw).replace(/\s+/g, ' ').trim();
    if (/^[=+\-@\t\r]/.test(str)) {
        str = `'${str}`;
    }
    if (/[",\r\n]/.test(str)) {
        return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
}

/**
 * Valida que el prefijo SHA-1 de k-Anonymity tenga exactamente 5 caracteres hexadecimales.
 */
function isValidSha1Prefix(prefix) {
    return typeof prefix === 'string' && SHA1_PREFIX_REGEX.test(prefix.trim());
}

/**
 * Valida que una URL sea http(s) segura (bloqueando `javascript:` o `data:`).
 */
function isSafeHttpUrl(urlStr) {
    if (!urlStr || typeof urlStr !== 'string') return false;
    try {
        const parsed = new URL(urlStr.trim());
        return parsed.protocol === 'https:' || parsed.protocol === 'http:';
    } catch {
        return false;
    }
}

module.exports = {
    escapeHtml,
    decodeBasicEntities,
    stripHtmlSafe,
    safePathJoin,
    sanitizeCsvCell,
    isValidSha1Prefix,
    isSafeHttpUrl
};
