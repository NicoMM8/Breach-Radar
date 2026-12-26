const test = require('node:test');
const assert = require('node:assert/strict');
const { createServer } = require('../src/server');
const { normalizeBreach } = require('../src/feeds/hibp-breaches');

async function startTestServer() {
    const breaches = [
        normalizeBreach({ Name: 'Adobe', Title: 'Adobe', Domain: 'adobe.com', BreachDate: '2013-10-04', PwnCount: 152445165, DataClasses: ['Email addresses', 'Passwords'] }),
        normalizeBreach({ Name: 'TiendaES', Title: 'TiendaES', Domain: 'tienda.es', BreachDate: '2025-05-01', PwnCount: 5000, DataClasses: ['Email addresses'] })
    ];
    const rw = {
        month: '2026-12',
        global: { data: [{ victim: 'TestVictim', group: 'LockBit', country: 'US', countryNameEs: 'Estados Unidos', activity: 'Tecnología', attackDate: '2026-12-26' }], source: 'mock' },
        es: { data: [{ victim: 'VictimaES', group: 'Qilin', country: 'ES', countryNameEs: 'España', activity: 'Comercio', attackDate: '2026-12-25' }], source: 'mock' }
    };
    const kev = {
        data: [
            { cveID: 'CVE-2026-0001', vendorProject: 'Test', product: 'App', vulnerabilityName: 'RCE', dateAdded: '2026-12-20', knownRansomwareCampaignUse: 'Known', requiresMitigationOrNoPatch: true, patchStatusLabelEs: 'Solo mitigación / sin parche definitivo', ransomwareLabelEs: 'Confirmado', epss: 0.72 }
        ],
        source: 'mock'
    };
    const nvd = {
        data: [
            { cveID: 'CVE-2026-0001', published: '2026-12-20', cvssScore: 9.8, severity: 'CRITICAL', severityLabel: 'Crítica', patchStatus: 'UNPATCHED', patchStatusLabelEs: 'Sin parche confirmado', vulnStatusEs: 'Analizada', summaryEs: 'Fallo crítico' }
        ],
        source: 'mock'
    };
    const phish = { data: [{ domain: 'bad.cc', defangedDomain: 'bad[.]cc', defangedUrl: 'hxxps://bad[.]cc/login', targetBrand: 'PayPal', country: 'ES', countryNameEs: 'España', attackType: 'phishing', attackTypeLabelEs: 'Phishing activo' }], source: 'mock' };
    const feodo = { data: [{ ipAddress: '1.2.3.4', port: 443, malware: 'Emotet', statusEs: 'Activo', country: 'DE', countryNameEs: 'Alemania', asName: 'Hetzner', lastOnline: '2026-12-25' }], source: 'mock' };
    const incibe = { data: [{ guid: '1', title: 'Aviso INCIBE', link: 'https://www.incibe.es', pubDate: '2026-12-23', description: 'Detalle' }], source: 'mock' };
    const incibeVulns = {
        data: [
            {
                guid: '726306',
                cveID: 'CVE-2026-0001',
                link: 'https://www.incibe.es/incibe-cert/alerta-temprana/vulnerabilidades/cve-2026-0001',
                publishedDate: '2026-12-26',
                cwe: 'CWE-862',
                cvssScore: 6.5,
                cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
                severity: 'MODERATE',
                severityLabel: 'Moderada',
                summaryEs: 'Vulnerabilidad INCIBE-CERT de prueba'
            }
        ],
        source: 'mock'
    };

    const server = createServer({
        getBreaches: async () => ({ data: breaches, source: 'mock' }),
        getRansomware: async () => rw,
        getRansomwareByCountry: async (iso) => (iso === 'ES' ? rw.es : { data: [], source: 'mock' }),
        getRansomwareByMonth: async () => rw.global,
        getKev: async () => kev,
        getIncibe: async () => incibe,
        getIncibeVulns: async () => incibeVulns,
        getNvdCves: async () => nvd,
        getOpenPhish: async () => phish,
        getFeodoC2: async () => feodo,
        getPasswordRange: async (prefix) => ({ prefix, text: `${'0'.repeat(35)}:12\n` }),
        getCacheMeta: () => ({ 'hibp-breaches': { updatedAt: '2026-12-26T00:00:00Z', bytes: 1024 } })
    });

    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    return { server, baseUrl: `http://127.0.0.1:${addr.port}` };
}

test('endpoints REST de Vigía responden correctamente con filtros de país, tipo y CVEs', async () => {
    const { server, baseUrl } = await startTestServer();
    try {
        const health = await fetch(`${baseUrl}/api/health`);
        assert.equal(health.status, 200);
        assert.equal(health.headers.get('x-content-type-options'), 'nosniff');

        const ov = await fetch(`${baseUrl}/api/overview`).then(r => r.json());
        assert.equal(ov.breachesTotal, 2);
        assert.equal(ov.breachesRecentTotal, 1);
        assert.equal(ov.nvdRecentTotal, 1);
        assert.equal(ov.nvdAnalyzingCount, 0);
        assert.equal(ov.nvdAnalyzedUnpatchedCount, 1);
        assert.ok(Array.isArray(ov.dailyTrend?.series) && ov.dailyTrend.series.length === 30);
        assert.equal(ov.openPhishTotal, 1);
        assert.equal(ov.feodoTotal, 1);
        assert.equal(ov.kevNoPatchCount, 1);
        assert.equal(ov.incibeVulnsTotal, 1);
        assert.ok(Array.isArray(ov.countryRanking?.countries) && ov.countryRanking.countries.length > 0);
        assert.equal(ov.countryRanking.countries[0].code, 'ES');
        assert.ok(Array.isArray(ov.threatVectors) && ov.threatVectors.length === 5);

        const incibeVulnsRes = await fetch(`${baseUrl}/api/incibe-vulns?severity=MODERATE`).then(r => r.json());
        assert.equal(incibeVulnsRes.total, 1);
        assert.equal(incibeVulnsRes.items[0].cveID, 'CVE-2026-0001');
        assert.equal(incibeVulnsRes.items[0].inKev, true);

        const esBreaches = await fetch(`${baseUrl}/api/breaches?country=ES`).then(r => r.json());
        assert.equal(esBreaches.total, 1);
        assert.equal(esBreaches.items[0].title, 'TiendaES');

        const recentBreaches = await fetch(`${baseUrl}/api/breaches?sinceYear=2025`).then(r => r.json());
        assert.equal(recentBreaches.total, 1);
        assert.equal(recentBreaches.items[0].title, 'TiendaES');

        const rwEs = await fetch(`${baseUrl}/api/ransomware?country=ES`).then(r => r.json());
        assert.equal(rwEs.total, 1);
        assert.equal(rwEs.items[0].victim, 'VictimaES');

        const threats = await fetch(`${baseUrl}/api/threats?type=phishing&country=ES`).then(r => r.json());
        assert.equal(threats.total, 1);
        assert.equal(threats.items[0].attackType, 'phishing');

        const cves = await fetch(`${baseUrl}/api/cves?patchStatus=UNPATCHED`).then(r => r.json());
        assert.equal(cves.total, 1);
        assert.equal(cves.items[0].inKev, true);

        const kevNoPatch = await fetch(`${baseUrl}/api/kev?noPatchOnly=true&epssMin=0.5`).then(r => r.json());
        assert.equal(kevNoPatch.total, 1);

        const csvCves = await fetch(`${baseUrl}/api/export/csv?dataset=cves`).then(r => r.text());
        assert.ok(csvCves.includes('CVE-2026-0001'));

        const csvPhish = await fetch(`${baseUrl}/api/export/csv?dataset=phishing`).then(r => r.text());
        assert.ok(csvPhish.includes('hxxps://bad[.]cc/login'));

        const csvIncibeVulns = await fetch(`${baseUrl}/api/export/csv?dataset=incibe-vulns`).then(r => r.text());
        assert.ok(csvIncibeVulns.includes('CVE-2026-0001'));
        assert.ok(csvIncibeVulns.includes('CWE-862'));
    } finally {
        await new Promise(resolve => server.close(resolve));
    }
});
