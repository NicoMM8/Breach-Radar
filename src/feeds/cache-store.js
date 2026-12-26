/**
 * @fileoverview Caché local JSON en `data/cache/` con TTL y fallback automático
 * a caché expirada cuando una fuente externa no responde.
 */

const fs = require('fs');
const path = require('path');

const DEFAULT_CACHE_DIR = path.join(__dirname, '../../data/cache');
const DEFAULT_USER_AGENT = 'Breach-Radar/1.0 (+https://github.com/breach-radar)';

function ensureDir(dir) {
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
}

function readJsonFile(filePath) {
    if (!fs.existsSync(filePath)) return null;
    try {
        return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch {
        return null;
    }
}

function writeJsonAtomic(filePath, payload) {
    const tmpPath = `${filePath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(payload), 'utf8');
    fs.renameSync(tmpPath, filePath);
}

async function fetchWithTimeout(url, { timeoutMs = 15000, headers = {} } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const res = await fetch(url, {
            headers: {
                'User-Agent': DEFAULT_USER_AGENT,
                ...headers
            },
            signal: controller.signal
        });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status} fetching ${url}`);
        }
        return res;
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Obtiene un recurso (JSON o texto) con caché en disco, TTL y fallback stale.
 */
async function fetchCached(key, fetcher, { cacheDir = DEFAULT_CACHE_DIR, ttlMs = 6 * 60 * 60 * 1000, force = false } = {}) {
    ensureDir(cacheDir);
    const safeKey = String(key).replace(/[^a-zA-Z0-9._-]+/g, '_');
    const filePath = path.join(cacheDir, `${safeKey}.json`);

    if (!force && fs.existsSync(filePath)) {
        const stats = fs.statSync(filePath);
        if (Date.now() - stats.mtimeMs <= ttlMs) {
            const cached = readJsonFile(filePath);
            if (cached !== null) {
                return { data: cached, source: 'cache', updatedAt: new Date(stats.mtimeMs).toISOString() };
            }
        }
    }

    try {
        const fresh = await fetcher();
        try {
            writeJsonAtomic(filePath, fresh);
        } catch {
            // Ignorar error de escritura en disco si el FS es read-only
        }
        return { data: fresh, source: 'network', updatedAt: new Date().toISOString() };
    } catch (err) {
        const stale = readJsonFile(filePath);
        if (stale !== null) {
            const mtime = fs.statSync(filePath).mtimeMs;
            console.warn(`[CACHE] Fallo actualizando "${key}" (${err.message}). Usando caché previa.`);
            return { data: stale, source: 'stale-cache', updatedAt: new Date(mtime).toISOString(), warning: err.message };
        }
        throw err;
    }
}

function getCacheMetadata(cacheDir = DEFAULT_CACHE_DIR) {
    if (!fs.existsSync(cacheDir)) return {};
    const out = {};
    for (const file of fs.readdirSync(cacheDir).filter(f => f.endsWith('.json'))) {
        const stats = fs.statSync(path.join(cacheDir, file));
        out[file.replace(/\.json$/, '')] = {
            updatedAt: new Date(stats.mtimeMs).toISOString(),
            bytes: stats.size
        };
    }
    return out;
}

module.exports = {
    DEFAULT_CACHE_DIR,
    DEFAULT_USER_AGENT,
    fetchWithTimeout,
    fetchCached,
    getCacheMetadata
};
