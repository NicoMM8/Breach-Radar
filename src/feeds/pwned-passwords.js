/**
 * @fileoverview Proxy k-Anonymity hacia Pwned Passwords (HIBP).
 * SOLO acepta un prefijo SHA-1 de 5 caracteres hexadecimales (`Add-Padding: true`).
 * Nunca recibe ni almacena contraseñas en texto plano.
 */

const { fetchWithTimeout } = require('./cache-store');
const { isValidSha1Prefix } = require('../utils/security');

const PWNED_PASSWORDS_RANGE_URL = 'https://api.pwnedpasswords.com/range/';

/**
 * Parsea la respuesta en texto plano `SUFFIX:COUNT` de Pwned Passwords.
 */
function parseRangeResponse(text) {
    if (!text || typeof text !== 'string') return [];
    const results = [];
    for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const idx = trimmed.indexOf(':');
        if (idx <= 0) continue;
        const suffix = trimmed.slice(0, idx).toUpperCase();
        const count = parseInt(trimmed.slice(idx + 1), 10);
        if (/^[0-9A-F]{35}$/.test(suffix) && Number.isFinite(count) && count > 0) {
            results.push({ suffix, count });
        }
    }
    return results;
}

async function fetchRangeByPrefix(prefix) {
    const clean = String(prefix || '').trim().toUpperCase();
    if (!isValidSha1Prefix(clean)) {
        throw new Error('Prefijo SHA-1 inválido: debe tener exactamente 5 caracteres hexadecimales.');
    }

    const res = await fetchWithTimeout(`${PWNED_PASSWORDS_RANGE_URL}${clean}`, {
        timeoutMs: 10000,
        headers: { 'Add-Padding': 'true' }
    });
    const text = await res.text();
    return {
        prefix: clean,
        text,
        entriesCount: parseRangeResponse(text).length
    };
}

module.exports = {
    PWNED_PASSWORDS_RANGE_URL,
    parseRangeResponse,
    fetchRangeByPrefix
};
