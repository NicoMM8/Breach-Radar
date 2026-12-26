/**
 * @fileoverview Servidor HTTP local seguro para Vigía (bind exclusivo en 127.0.0.1).
 * Sin dependencias externas: usa únicamente `node:http`, `node:fs` y `node:path`.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');

const { fetchHibpBreaches } = require('./feeds/hibp-breaches');
const {
    SUPPORTED_COUNTRIES,
    getCurrentYearMonth,
    fetchRansomwareFeeds,
    fetchRansomwareByCountry,
    fetchRansomwareByMonth,
    summarizeRansomware
} = require('./feeds/ransomware-live');
const { fetchCisaKev } = require('./feeds/cisa-kev');
const { fetchIncibeAlerts } = require('./feeds/incibe-rss');
const { fetchIncibeVulns } = require('./feeds/incibe-vulns');
const { fetchRecentNvdCves } = require('./feeds/nvd-cves');
const { fetchOpenPhish } = require('./feeds/openphish');
const { fetchFeodoC2 } = require('./feeds/feodo-c2');
const { fetchRangeByPrefix } = require('./feeds/pwned-passwords');
const { getCacheMetadata } = require('./feeds/cache-store');
const { buildActionPlan } = require('./intel/action-plan');
const { POPULAR_SERVICES } = require('./intel/password-links');
const { buildCountryRanking, buildThreatVectorSummary } = require('./intel/threat-stats');
const {
    buildStixBundle,
    buildBreachesCsv,
    buildRansomwareCsv,
    buildKevCsv,
    buildNvdCsv,
    buildPhishingCsv,
    buildIncibeVulnsCsv
} = require('./intel/stix-exporter');
const { safePathJoin, isValidSha1Prefix } = require('./utils/security');

const PUBLIC_DIR = path.join(__dirname, '../public');
const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = parseInt(process.env.PORT || '3456', 10) || 3456;

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon'
};

const SECURITY_HEADERS = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
};

function sendJson(res, statusCode, payload) {
    res.writeHead(statusCode, {
        ...SECURITY_HEADERS,
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
    });
    res.end(JSON.stringify(payload));
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
    res.writeHead(statusCode, {
        ...SECURITY_HEADERS,
        'Content-Type': contentType,
        'Cache-Control': 'no-store',
        ...extraHeaders
    });
    res.end(text);
}

function readJsonBody(req, maxBytes = 65536) {
    return new Promise((resolve, reject) => {
        let size = 0;
        const chunks = [];
        req.on('data', chunk => {
            size += chunk.length;
            if (size > maxBytes) {
                reject(new Error('Body too large'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            try {
                const raw = Buffer.concat(chunks).toString('utf8').trim();
                resolve(raw ? JSON.parse(raw) : {});
            } catch {
                reject(new Error('Invalid JSON body'));
            }
        });
        req.on('error', reject);
    });
}

function serveStaticFile(res, urlPath) {
    const targetRel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
    let filePath;
    try {
        filePath = safePathJoin(PUBLIC_DIR, targetRel);
    } catch {
        return sendJson(res, 403, { error: 'Forbidden' });
    }

    if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
        return sendJson(res, 404, { error: 'Not found' });
    }

    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': 'no-cache'
    });
    res.end(fs.readFileSync(filePath));
}

function parsePagination(searchParams, defaultLimit = 50, maxLimit = 250) {
    const limit = Math.min(Math.max(parseInt(searchParams.get('limit') || String(defaultLimit), 10) || defaultLimit, 1), maxLimit);
    const offset = Math.max(parseInt(searchParams.get('offset') || '0', 10) || 0, 0);
    return { limit, offset };
}

function createServer(overrides = {}) {
    const deps = {
        getBreaches: overrides.getBreaches || ((opts) => fetchHibpBreaches(opts)),
        getRansomware: overrides.getRansomware || ((opts) => fetchRansomwareFeeds(opts)),
        getRansomwareByCountry: overrides.getRansomwareByCountry || ((iso, opts) => fetchRansomwareByCountry(iso, opts)),
        getRansomwareByMonth: overrides.getRansomwareByMonth || ((ym, opts) => fetchRansomwareByMonth(ym, opts)),
        getKev: overrides.getKev || ((opts) => fetchCisaKev(opts)),
        getIncibe: overrides.getIncibe || ((opts) => fetchIncibeAlerts(opts)),
        getIncibeVulns: overrides.getIncibeVulns || ((opts) => fetchIncibeVulns(opts)),
        getNvdCves: overrides.getNvdCves || ((opts) => fetchRecentNvdCves(opts)),
        getOpenPhish: overrides.getOpenPhish || ((opts) => fetchOpenPhish(opts)),
        getFeodoC2: overrides.getFeodoC2 || ((opts) => fetchFeodoC2(opts)),
        getPasswordRange: overrides.getPasswordRange || ((prefix) => fetchRangeByPrefix(prefix)),
        getCacheMeta: overrides.getCacheMeta || (() => getCacheMetadata())
    };

    return http.createServer(async (req, res) => {
        const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
        const pathname = parsedUrl.pathname;
        const method = (req.method || 'GET').toUpperCase();

        try {
            if (method === 'GET' && pathname === '/api/health') {
                return sendJson(res, 200, { status: 'ok', service: 'vigia', version: '2.0.0' });
            }

            if (method === 'GET' && pathname === '/api/overview') {
                const [breachesRes, rwRes, kevRes, incibeRes, incibeVulnsRes, nvdRes, phishRes, feodoRes] = await Promise.all([
                    deps.getBreaches({ force: false }),
                    deps.getRansomware({ force: false }),
                    deps.getKev({ force: false }),
                    deps.getIncibe({ force: false }),
                    deps.getIncibeVulns({ force: false }),
                    deps.getNvdCves({ force: false }),
                    deps.getOpenPhish({ force: false }),
                    deps.getFeodoC2({ force: false })
                ]);

                const breaches = breachesRes.data || [];
                const severityCounts = { CRITICAL: 0, HIGH: 0, MODERATE: 0, LOW: 0 };
                let mustChangeCount = 0;
                let totalAccounts = 0;
                for (const b of breaches) {
                    severityCounts[b.severity] = (severityCounts[b.severity] || 0) + 1;
                    if (b.mustChangePassword) mustChangeCount++;
                    totalAccounts += Number(b.pwnCount) || 0;
                }

                const kevList = kevRes.data || [];
                const kevRansomware = kevList.filter(k => String(k.knownRansomwareCampaignUse).toLowerCase() === 'known').length;
                const kevNoPatchCount = kevList.filter(k => k.requiresMitigationOrNoPatch).length;

                const nvdList = nvdRes.data || [];
                const nvdAnalyzingCount = nvdList.filter(c => c.patchStatus === 'ANALYZING').length;
                const nvdAnalyzedUnpatchedCount = nvdList.filter(c => c.patchStatus === 'UNPATCHED').length;
                const nvdPatchedCount = nvdList.filter(c => c.patchStatus === 'PATCHED').length;
                const nvdUnpatchedCount = nvdAnalyzingCount + nvdAnalyzedUnpatchedCount;

                const breachesRecentTotal = breaches.filter(b => String(b.breachDate || '').slice(0, 4) >= '2025').length;

                const rwGlobalList = rwRes.global?.data || [];
                const statsGlobal = rwRes.statsGlobal || summarizeRansomware(rwGlobalList);
                const phishList = phishRes.data || [];
                const feodoList = feodoRes.data || [];
                const incibeList = incibeRes.data || [];
                const incibeVulnsList = incibeVulnsRes.data || [];

                const countryRanking = buildCountryRanking({
                    ransomware: rwGlobalList,
                    phishing: phishList,
                    botnets: feodoList,
                    incibe: incibeList
                }, 10);

                const threatVectors = buildThreatVectorSummary({
                    ransomware: rwGlobalList,
                    phishing: phishList,
                    botnets: feodoList,
                    nvdRecent: nvdList,
                    kev: kevList,
                    incibeAlerts: incibeList,
                    incibeVulns: incibeVulnsList
                });

                return sendJson(res, 200, {
                    breachesTotal: breaches.length,
                    breachesRecentTotal,
                    totalAccountsExposed: totalAccounts,
                    mustChangePasswordCount: mustChangeCount,
                    severityCounts,
                    currentMonth: rwRes.month || getCurrentYearMonth(),
                    ransomwareGlobalTotal: rwGlobalList.length,
                    ransomwareEsTotal: (rwRes.es?.data || []).length,
                    statsGlobal,
                    statsEs: rwRes.statsEs || summarizeRansomware(rwRes.es?.data || []),
                    dailyTrend: statsGlobal.dailyTrend,
                    kevTotal: kevList.length,
                    kevRansomwareCount: kevRansomware,
                    kevNoPatchCount,
                    nvdRecentTotal: nvdList.length,
                    nvdUnpatchedCount,
                    nvdAnalyzingCount,
                    nvdAnalyzedUnpatchedCount,
                    nvdPatchedCount,
                    openPhishTotal: phishList.length,
                    feodoTotal: feodoList.length,
                    incibeTotal: incibeList.length,
                    incibeVulnsTotal: incibeVulnsList.length,
                    countryRanking,
                    threatVectors,
                    attackTypeCounts: {
                        ransomware: rwGlobalList.length,
                        phishing: phishList.length,
                        botnet: feodoList.length,
                        incibe: incibeList.length
                    },
                    supportedCountries: SUPPORTED_COUNTRIES,
                    popularServices: POPULAR_SERVICES,
                    cache: deps.getCacheMeta()
                });
            }

            if (method === 'GET' && pathname === '/api/breaches') {
                const breachesRes = await deps.getBreaches({ force: false });
                const q = (parsedUrl.searchParams.get('q') || '').toLowerCase().trim();
                const severity = (parsedUrl.searchParams.get('severity') || '').toUpperCase().trim();
                const country = (parsedUrl.searchParams.get('country') || '').toUpperCase().trim();
                const sinceYear = (parsedUrl.searchParams.get('sinceYear') || '').trim();
                const mustChange = parsedUrl.searchParams.get('mustChange');
                const { limit, offset } = parsePagination(parsedUrl.searchParams, 20, 250);

                let items = breachesRes.data || [];
                if (q) {
                    items = items.filter(b =>
                        String(b.title || '').toLowerCase().includes(q) ||
                        String(b.domain || '').toLowerCase().includes(q) ||
                        String(b.name || '').toLowerCase().includes(q) ||
                        (b.classifiedDataClasses || []).some(dc => dc.es.toLowerCase().includes(q) || dc.raw.toLowerCase().includes(q))
                    );
                }
                if (severity && ['CRITICAL', 'HIGH', 'MODERATE', 'LOW'].includes(severity)) {
                    items = items.filter(b => b.severity === severity);
                }
                if (country && country !== 'ALL') {
                    items = items.filter(b => String(b.country || 'INTL').toUpperCase() === country);
                }
                if (/^\d{4}$/.test(sinceYear)) {
                    items = items.filter(b => String(b.breachDate || '').slice(0, 4) >= sinceYear);
                }
                if (mustChange === 'true') {
                    items = items.filter(b => b.mustChangePassword === true);
                }

                return sendJson(res, 200, {
                    total: items.length,
                    offset,
                    limit,
                    source: breachesRes.source,
                    updatedAt: breachesRes.updatedAt,
                    items: items.slice(offset, offset + limit)
                });
            }

            if (method === 'POST' && pathname === '/api/action-plan') {
                const body = await readJsonBody(req);
                const services = Array.isArray(body?.services) ? body.services : [];
                const breachesRes = await deps.getBreaches({ force: false });
                return sendJson(res, 200, buildActionPlan(services, breachesRes.data || []));
            }

            if (method === 'GET' && pathname.startsWith('/api/password-prefix/')) {
                const prefix = pathname.slice('/api/password-prefix/'.length).trim().toUpperCase();
                if (!isValidSha1Prefix(prefix)) {
                    return sendJson(res, 400, { error: 'El prefijo SHA-1 debe tener exactamente 5 caracteres hexadecimales.' });
                }
                const range = await deps.getPasswordRange(prefix);
                return sendText(res, 200, range.text, 'text/plain; charset=utf-8');
            }

            if (method === 'GET' && pathname === '/api/ransomware') {
                const scope = (parsedUrl.searchParams.get('scope') || '').toLowerCase();
                let country = (parsedUrl.searchParams.get('country') || '').toUpperCase().trim();
                if (!country && scope === 'es') country = 'ES';
                if (!country || scope === 'global') country = country || 'ALL';

                const month = (parsedUrl.searchParams.get('month') || '').trim();
                const q = (parsedUrl.searchParams.get('q') || '').toLowerCase().trim();
                const group = (parsedUrl.searchParams.get('group') || '').toLowerCase().trim();
                const sector = (parsedUrl.searchParams.get('sector') || '').toLowerCase().trim();
                const { limit, offset } = parsePagination(parsedUrl.searchParams, 50, 250);

                let bundle;
                if (country && country !== 'ALL') {
                    if (!/^[A-Z]{2}$/.test(country)) {
                        return sendJson(res, 400, { error: 'Código de país ISO-2 inválido.' });
                    }
                    bundle = await deps.getRansomwareByCountry(country, { force: false });
                } else if (month) {
                    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) {
                        return sendJson(res, 400, { error: 'Formato de mes inválido (YYYY-MM).' });
                    }
                    bundle = await deps.getRansomwareByMonth(month, { force: false });
                } else {
                    const rwRes = await deps.getRansomware({ force: false });
                    bundle = rwRes.global;
                }

                let items = bundle?.data || [];
                if (country && country !== 'ALL' && month) {
                    items = items.filter(r => String(r.attackDate || '').startsWith(month));
                }
                if (q) {
                    items = items.filter(r =>
                        String(r.victim || '').toLowerCase().includes(q) ||
                        String(r.group || '').toLowerCase().includes(q) ||
                        String(r.activity || '').toLowerCase().includes(q) ||
                        String(r.countryNameEs || '').toLowerCase().includes(q) ||
                        String(r.domain || '').toLowerCase().includes(q)
                    );
                }
                if (group) items = items.filter(r => String(r.group || '').toLowerCase() === group);
                if (sector) items = items.filter(r => String(r.activity || '').toLowerCase() === sector);

                return sendJson(res, 200, {
                    country,
                    month: month || getCurrentYearMonth(),
                    total: items.length,
                    offset,
                    limit,
                    source: bundle?.source,
                    updatedAt: bundle?.updatedAt,
                    stats: summarizeRansomware(items),
                    items: items.slice(offset, offset + limit)
                });
            }

            if (method === 'GET' && pathname === '/api/phishing') {
                const q = (parsedUrl.searchParams.get('q') || '').toLowerCase().trim();
                const country = (parsedUrl.searchParams.get('country') || '').toUpperCase().trim();
                const { limit, offset } = parsePagination(parsedUrl.searchParams, 50, 300);

                const phishRes = await deps.getOpenPhish({ force: false });
                let items = phishRes.data || [];
                if (country && country !== 'ALL') {
                    items = items.filter(p => String(p.country || 'INTL').toUpperCase() === country);
                }
                if (q) {
                    items = items.filter(p =>
                        String(p.domain || '').toLowerCase().includes(q) ||
                        String(p.targetBrand || '').toLowerCase().includes(q) ||
                        String(p.defangedUrl || '').toLowerCase().includes(q)
                    );
                }

                return sendJson(res, 200, {
                    total: items.length,
                    offset,
                    limit,
                    source: phishRes.source,
                    updatedAt: phishRes.updatedAt,
                    items: items.slice(offset, offset + limit)
                });
            }

            if (method === 'GET' && pathname === '/api/botnets') {
                const q = (parsedUrl.searchParams.get('q') || '').toLowerCase().trim();
                const country = (parsedUrl.searchParams.get('country') || '').toUpperCase().trim();

                const feodoRes = await deps.getFeodoC2({ force: false });
                let items = feodoRes.data || [];
                if (country && country !== 'ALL') {
                    items = items.filter(b => String(b.country || 'INTL').toUpperCase() === country);
                }
                if (q) {
                    items = items.filter(b =>
                        String(b.ipAddress || '').toLowerCase().includes(q) ||
                        String(b.malware || '').toLowerCase().includes(q) ||
                        String(b.asName || '').toLowerCase().includes(q) ||
                        String(b.countryNameEs || '').toLowerCase().includes(q)
                    );
                }

                return sendJson(res, 200, {
                    total: items.length,
                    source: feodoRes.source,
                    updatedAt: feodoRes.updatedAt,
                    items
                });
            }

            if (method === 'GET' && pathname === '/api/threats') {
                const type = (parsedUrl.searchParams.get('type') || 'all').toLowerCase();
                const country = (parsedUrl.searchParams.get('country') || 'ALL').toUpperCase().trim();
                const q = (parsedUrl.searchParams.get('q') || '').toLowerCase().trim();
                const { limit, offset } = parsePagination(parsedUrl.searchParams, 50, 200);

                const [rwBundle, phishRes, feodoRes, incibeRes] = await Promise.all([
                    (country !== 'ALL' && /^[A-Z]{2}$/.test(country))
                        ? deps.getRansomwareByCountry(country, { force: false })
                        : deps.getRansomware({ force: false }).then(r => r.global),
                    deps.getOpenPhish({ force: false }),
                    deps.getFeodoC2({ force: false }),
                    deps.getIncibe({ force: false })
                ]);

                const combined = [];
                if (type === 'all' || type === 'ransomware') {
                    for (const r of (rwBundle?.data || []).slice(0, 120)) {
                        combined.push({
                            date: r.attackDate || '',
                            attackType: 'ransomware',
                            attackTypeLabelEs: 'Ransomware',
                            target: r.victim,
                            actorOrBrand: r.group,
                            country: r.country,
                            countryNameEs: r.countryNameEs || r.country,
                            summaryEs: r.summaryEs || `Incidente atribuido a ${r.group} en el sector ${r.activity || 'Sin clasificar'}.`,
                            descriptionOriginal: r.description || '',
                            detail: r.summaryEs || `${r.activity || 'Sin clasificar'}`
                        });
                    }
                }
                if (type === 'all' || type === 'phishing') {
                    for (const p of (phishRes?.data || [])) {
                        if (country !== 'ALL' && String(p.country).toUpperCase() !== country) continue;
                        combined.push({
                            date: '',
                            attackType: 'phishing',
                            attackTypeLabelEs: 'Phishing activo',
                            target: p.defangedUrl,
                            actorOrBrand: p.targetBrand,
                            country: p.country,
                            countryNameEs: p.countryNameEs,
                            detail: `Dominio: ${p.defangedDomain}`
                        });
                    }
                }
                if (type === 'all' || type === 'botnet') {
                    for (const b of (feodoRes?.data || [])) {
                        if (country !== 'ALL' && String(b.country).toUpperCase() !== country) continue;
                        combined.push({
                            date: b.lastOnline || b.firstSeen || '',
                            attackType: 'botnet',
                            attackTypeLabelEs: 'Botnet / C2',
                            target: `${b.ipAddress}${b.port ? `:${b.port}` : ''}`,
                            actorOrBrand: b.malware,
                            country: b.country,
                            countryNameEs: b.countryNameEs,
                            detail: `${b.statusEs} · ${b.asName || 'Red sin identificar'}`
                        });
                    }
                }
                if (type === 'all' || type === 'incibe') {
                    for (const a of (incibeRes?.data || [])) {
                        if (country !== 'ALL' && country !== 'ES') continue;
                        combined.push({
                            date: a.pubDate || '',
                            attackType: 'incibe',
                            attackTypeLabelEs: 'Alerta INCIBE',
                            target: a.title,
                            actorOrBrand: 'INCIBE-CERT',
                            country: 'ES',
                            countryNameEs: 'España',
                            detail: a.description || '',
                            link: a.link || ''
                        });
                    }
                }

                let filtered = combined;
                if (q) {
                    filtered = combined.filter(item =>
                        `${item.target} ${item.actorOrBrand} ${item.countryNameEs} ${item.detail} ${item.attackTypeLabelEs}`.toLowerCase().includes(q)
                    );
                }

                return sendJson(res, 200, {
                    type,
                    country,
                    total: filtered.length,
                    offset,
                    limit,
                    items: filtered.slice(offset, offset + limit)
                });
            }

            if (method === 'GET' && pathname === '/api/kev') {
                const q = (parsedUrl.searchParams.get('q') || '').toLowerCase().trim();
                const ransomwareOnly = parsedUrl.searchParams.get('ransomwareOnly') === 'true';
                const noPatchOnly = parsedUrl.searchParams.get('noPatchOnly') === 'true';
                const epssMin = parseFloat(parsedUrl.searchParams.get('epssMin') || '');
                const { limit, offset } = parsePagination(parsedUrl.searchParams, 40, 250);

                const kevRes = await deps.getKev({ force: false });
                let items = kevRes.data || [];
                if (q) {
                    items = items.filter(k =>
                        String(k.cveID || '').toLowerCase().includes(q) ||
                        String(k.vendorProject || '').toLowerCase().includes(q) ||
                        String(k.product || '').toLowerCase().includes(q) ||
                        String(k.vulnerabilityName || '').toLowerCase().includes(q)
                    );
                }
                if (ransomwareOnly) {
                    items = items.filter(k => String(k.knownRansomwareCampaignUse).toLowerCase() === 'known');
                }
                if (noPatchOnly) {
                    items = items.filter(k => k.requiresMitigationOrNoPatch === true);
                }
                if (Number.isFinite(epssMin) && epssMin > 0) {
                    items = items.filter(k => typeof k.epss === 'number' && k.epss >= epssMin);
                }

                return sendJson(res, 200, {
                    total: items.length,
                    offset,
                    limit,
                    source: kevRes.source,
                    updatedAt: kevRes.updatedAt,
                    items: items.slice(offset, offset + limit)
                });
            }

            if (method === 'GET' && pathname === '/api/cves') {
                const q = (parsedUrl.searchParams.get('q') || '').toLowerCase().trim();
                const patchStatus = (parsedUrl.searchParams.get('patchStatus') || 'ALL').toUpperCase().trim();
                const severity = (parsedUrl.searchParams.get('severity') || '').toUpperCase().trim();
                const exploitedOnly = parsedUrl.searchParams.get('exploitedOnly') === 'true';
                const { limit, offset } = parsePagination(parsedUrl.searchParams, 30, 150);

                const [nvdRes, kevRes] = await Promise.all([
                    deps.getNvdCves({ force: false }),
                    deps.getKev({ force: false })
                ]);

                const kevIds = new Set((kevRes.data || []).map(k => String(k.cveID || '').toUpperCase()));
                let items = (nvdRes.data || []).map(c => ({
                    ...c,
                    inKev: kevIds.has(String(c.cveID || '').toUpperCase())
                }));

                if (q) {
                    items = items.filter(c =>
                        String(c.cveID || '').toLowerCase().includes(q) ||
                        String(c.summaryEs || '').toLowerCase().includes(q) ||
                        String(c.descriptionOriginal || '').toLowerCase().includes(q) ||
                        String(c.cwe || '').toLowerCase().includes(q)
                    );
                }
                if (patchStatus && patchStatus !== 'ALL') {
                    items = items.filter(c => c.patchStatus === patchStatus);
                }
                if (severity && ['CRITICAL', 'HIGH', 'MODERATE', 'LOW', 'UNKNOWN'].includes(severity)) {
                    items = items.filter(c => c.severity === severity);
                }
                if (exploitedOnly) {
                    items = items.filter(c => c.inKev || c.hasExploitRef);
                }

                return sendJson(res, 200, {
                    total: items.length,
                    offset,
                    limit,
                    source: nvdRes.source,
                    updatedAt: nvdRes.updatedAt,
                    items: items.slice(offset, offset + limit)
                });
            }

            if (method === 'GET' && pathname === '/api/incibe') {
                const incibeRes = await deps.getIncibe({ force: false });
                return sendJson(res, 200, {
                    total: (incibeRes.data || []).length,
                    source: incibeRes.source,
                    updatedAt: incibeRes.updatedAt,
                    items: incibeRes.data || []
                });
            }

            if (method === 'GET' && pathname === '/api/incibe-vulns') {
                const q = (parsedUrl.searchParams.get('q') || '').toLowerCase().trim();
                const severity = (parsedUrl.searchParams.get('severity') || '').toUpperCase().trim();
                const { limit, offset } = parsePagination(parsedUrl.searchParams, 25, 100);

                const [vulnsRes, kevRes] = await Promise.all([
                    deps.getIncibeVulns({ force: false }),
                    deps.getKev({ force: false })
                ]);

                const kevIds = new Set((kevRes.data || []).map(k => String(k.cveID || '').toUpperCase()));
                let items = (vulnsRes.data || []).map(v => ({
                    ...v,
                    inKev: kevIds.has(String(v.cveID || '').toUpperCase())
                }));

                if (q) {
                    items = items.filter(v =>
                        String(v.cveID || '').toLowerCase().includes(q) ||
                        String(v.cwe || '').toLowerCase().includes(q) ||
                        String(v.summaryEs || '').toLowerCase().includes(q) ||
                        String(v.descriptionOriginal || '').toLowerCase().includes(q) ||
                        String(v.cvssVector || '').toLowerCase().includes(q)
                    );
                }
                if (severity && ['CRITICAL', 'HIGH', 'MODERATE', 'LOW', 'UNKNOWN'].includes(severity)) {
                    items = items.filter(v => v.severity === severity);
                }

                return sendJson(res, 200, {
                    total: items.length,
                    offset,
                    limit,
                    source: vulnsRes.source,
                    updatedAt: vulnsRes.updatedAt,
                    items: items.slice(offset, offset + limit)
                });
            }

            if (method === 'POST' && pathname === '/api/sync') {
                const [breachesRes, rwRes, kevRes, incibeRes, incibeVulnsRes, nvdRes, phishRes, feodoRes] = await Promise.all([
                    deps.getBreaches({ force: true }),
                    deps.getRansomware({ force: true }),
                    deps.getKev({ force: true }),
                    deps.getIncibe({ force: true }),
                    deps.getIncibeVulns({ force: true }),
                    deps.getNvdCves({ force: true }),
                    deps.getOpenPhish({ force: true }),
                    deps.getFeodoC2({ force: true })
                ]);
                return sendJson(res, 200, {
                    syncedAt: new Date().toISOString(),
                    counts: {
                        breaches: (breachesRes.data || []).length,
                        ransomwareGlobal: (rwRes.global?.data || []).length,
                        ransomwareEs: (rwRes.es?.data || []).length,
                        kev: (kevRes.data || []).length,
                        nvdRecent: (nvdRes.data || []).length,
                        openPhish: (phishRes.data || []).length,
                        feodoC2: (feodoRes.data || []).length,
                        incibe: (incibeRes.data || []).length,
                        incibeVulns: (incibeVulnsRes.data || []).length
                    }
                });
            }

            if (method === 'GET' && pathname === '/api/export/stix') {
                const [breachesRes, rwRes, kevRes] = await Promise.all([
                    deps.getBreaches({ force: false }),
                    deps.getRansomware({ force: false }),
                    deps.getKev({ force: false })
                ]);
                const bundle = buildStixBundle({
                    ransomware: rwRes.global?.data || [],
                    kev: kevRes.data || [],
                    breaches: breachesRes.data || []
                });
                return sendText(
                    res,
                    200,
                    JSON.stringify(bundle, null, 2),
                    'application/stix+json; charset=utf-8',
                    { 'Content-Disposition': 'attachment; filename="vigia-stix-2.1.json"' }
                );
            }

            if (method === 'GET' && pathname === '/api/export/csv') {
                const dataset = (parsedUrl.searchParams.get('dataset') || 'breaches').toLowerCase();
                if (dataset === 'ransomware') {
                    const country = (parsedUrl.searchParams.get('country') || '').toUpperCase();
                    const scope = (parsedUrl.searchParams.get('scope') || '').toLowerCase();
                    const targetIso = /^[A-Z]{2}$/.test(country) ? country : (scope === 'es' ? 'ES' : '');
                    const list = targetIso
                        ? ((await deps.getRansomwareByCountry(targetIso, { force: false })).data || [])
                        : ((await deps.getRansomware({ force: false })).global?.data || []);
                    return sendText(res, 200, buildRansomwareCsv(list), 'text/csv; charset=utf-8', {
                        'Content-Disposition': `attachment; filename="ransomware-${targetIso || 'global'}.csv"`
                    });
                }
                if (dataset === 'kev') {
                    const kevRes = await deps.getKev({ force: false });
                    return sendText(res, 200, buildKevCsv(kevRes.data || []), 'text/csv; charset=utf-8', {
                        'Content-Disposition': 'attachment; filename="cisa-kev-epss.csv"'
                    });
                }
                if (dataset === 'cves') {
                    const nvdRes = await deps.getNvdCves({ force: false });
                    return sendText(res, 200, buildNvdCsv(nvdRes.data || []), 'text/csv; charset=utf-8', {
                        'Content-Disposition': 'attachment; filename="nvd-cves-recientes.csv"'
                    });
                }
                if (dataset === 'phishing') {
                    const phishRes = await deps.getOpenPhish({ force: false });
                    return sendText(res, 200, buildPhishingCsv(phishRes.data || []), 'text/csv; charset=utf-8', {
                        'Content-Disposition': 'attachment; filename="openphish-activo.csv"'
                    });
                }
                if (dataset === 'incibe-vulns') {
                    const vulnsRes = await deps.getIncibeVulns({ force: false });
                    return sendText(res, 200, buildIncibeVulnsCsv(vulnsRes.data || []), 'text/csv; charset=utf-8', {
                        'Content-Disposition': 'attachment; filename="incibe-cert-vulnerabilidades.csv"'
                    });
                }
                const breachesRes = await deps.getBreaches({ force: false });
                return sendText(res, 200, buildBreachesCsv(breachesRes.data || []), 'text/csv; charset=utf-8', {
                    'Content-Disposition': 'attachment; filename="hibp-breaches.csv"'
                });
            }

            if (method === 'GET' && !pathname.startsWith('/api/')) {
                return serveStaticFile(res, pathname);
            }

            return sendJson(res, 404, { error: 'Endpoint no encontrado' });
        } catch (err) {
            if (err.message === 'Invalid JSON body' || err.message === 'Body too large') {
                return sendJson(res, 400, { error: err.message });
            }
            console.error('[SERVER]', method, pathname, err.message);
            return sendJson(res, 500, { error: 'Error interno al procesar la solicitud' });
        }
    });
}

if (require.main === module) {
    const server = createServer();
    server.listen(DEFAULT_PORT, DEFAULT_HOST, () => {
        console.log('==================================================');
        console.log(' Vigía v2.0 activo en local:');
        console.log(` -> http://${DEFAULT_HOST}:${DEFAULT_PORT}`);
        console.log('==================================================');
    });
}

module.exports = { createServer };
