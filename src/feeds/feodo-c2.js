/**
 * @fileoverview Conector de servidores C2 / botnets rastreados por Feodo Tracker (Abuse.ch).
 */

const { fetchCached, fetchWithTimeout } = require('./cache-store');

const FEODO_FEED_URL = 'https://feodotracker.abuse.ch/downloads/ipblocklist.json';
const TTL_MS = 2 * 60 * 60 * 1000;

const regionDisplay = new Intl.DisplayNames(['es'], { type: 'region' });

function countryLabelEs(code) {
    const clean = String(code || '').toUpperCase().trim();
    if (!clean) return 'Sin confirmar';
    if (/^[A-Z]{2}$/.test(clean)) {
        try {
            return regionDisplay.of(clean) || clean;
        } catch {
            return clean;
        }
    }
    return clean;
}

function normalizeFeodoList(rawList) {
    if (!Array.isArray(rawList)) return [];
    return rawList.map(item => {
        const status = String(item?.status || 'unknown').toLowerCase();
        const isOnline = status === 'online';
        const country = String(item?.country || '').toUpperCase().trim();
        return {
            ipAddress: String(item?.ip_address || '').trim(),
            port: Number(item?.port) || null,
            status,
            statusEs: isOnline ? 'Activo' : 'Inactivo',
            malware: String(item?.malware || 'Desconocido').trim(),
            hostname: item?.hostname || '',
            asNumber: item?.as_number || null,
            asName: String(item?.as_name || '').trim(),
            country: country || 'INTL',
            countryNameEs: countryLabelEs(country),
            firstSeen: item?.first_seen || '',
            lastOnline: item?.last_online || '',
            attackType: 'botnet',
            attackTypeLabelEs: 'Botnet / Servidor C2'
        };
    }).sort((a, b) => String(b.lastOnline || '').localeCompare(String(a.lastOnline || '')));
}

async function fetchFeodoC2({ force = false, cacheDir } = {}) {
    return fetchCached(
        'feodo-c2',
        async () => {
            const res = await fetchWithTimeout(FEODO_FEED_URL, { timeoutMs: 12000 });
            return normalizeFeodoList(await res.json());
        },
        { force, cacheDir, ttlMs: TTL_MS }
    );
}

module.exports = {
    FEODO_FEED_URL,
    normalizeFeodoList,
    fetchFeodoC2
};
