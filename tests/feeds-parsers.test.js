const test = require('node:test');
const assert = require('node:assert/strict');
const { normalizeRansomwareList, summarizeRansomware } = require('../src/feeds/ransomware-live');
const { normalizeKevList } = require('../src/feeds/cisa-kev');
const { parseIncibeRss } = require('../src/feeds/incibe-rss');
const { normalizeBreach } = require('../src/feeds/hibp-breaches');

test('normalizeBreach genera summaryEs en español', () => {
    const b = normalizeBreach({
        Name: 'Example',
        Title: 'Ejemplo SA',
        Domain: 'ejemplo.es',
        BreachDate: '2026-11-10',
        PwnCount: 25000,
        DataClasses: ['Passwords', 'Email addresses', 'Phone numbers'],
        Description: 'Original English text'
    });
    assert.ok(b.summaryEs.includes('Ejemplo SA'));
    assert.ok(b.summaryEs.includes('contraseñas'));
    assert.equal(b.descriptionOriginal, 'Original English text');
});

test('normalizeRansomwareList unifica esquemas de recentvictims y countryvictims', () => {
    const items = normalizeRansomwareList([
        { victim: 'Acme Corp', group: 'lockbit', attackdate: '2026-12-20T00:00:00Z', country: 'US', activity: 'Manufacturing' },
        { post_title: 'Empresa ES', group_name: 'qilin', discovered: '2026-12-25T00:00:00Z', activity: 'Technology' }
    ], 'ES');

    assert.equal(items[0].victim, 'Empresa ES');
    assert.equal(items[0].country, 'ES');
    assert.equal(items[0].countryNameEs, 'España');
    assert.equal(items[0].activity, 'Tecnología');
    assert.equal(items[1].victim, 'Acme Corp');
    assert.equal(items[1].countryNameEs, 'Estados Unidos');
    assert.equal(items[1].activity, 'Industria y manufactura');

    const stats = summarizeRansomware(items);
    assert.equal(stats.total, 2);
    assert.equal(stats.topGroups.length, 2);
});

test('normalizeKevList ordena por dateAdded descendente', () => {
    const items = normalizeKevList({
        vulnerabilities: [
            { cveID: 'CVE-2024-0001', dateAdded: '2024-01-01', vendorProject: 'Old' },
            { cveID: 'CVE-2026-9999', dateAdded: '2026-12-23', vendorProject: 'New' }
        ]
    });
    assert.equal(items[0].cveID, 'CVE-2026-9999');
});

test('parseIncibeRss extrae avisos y limpia HTML de description', () => {
    const xml = `<rss><channel><item>
      <title>Alerta &amp; Vulnerabilidad crítica</title>
      <link>https://www.incibe.es/aviso-1</link>
      <pubDate>Wed, 23 Dec 2026 10:00:00 +0100</pubDate>
      <description>&lt;p&gt;Texto &lt;b&gt;importante&lt;/b&gt;&lt;/p&gt;</description>
    </item></channel></rss>`;

    const items = parseIncibeRss(xml);
    assert.equal(items.length, 1);
    assert.equal(items[0].title, 'Alerta & Vulnerabilidad crítica');
    assert.equal(items[0].description, 'Texto importante');
    assert.equal(items[0].link, 'https://www.incibe.es/aviso-1');
});
