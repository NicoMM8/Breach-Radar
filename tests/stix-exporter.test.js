const test = require('node:test');
const assert = require('node:assert/strict');
const { buildStixBundle, buildBreachesCsv, buildRansomwareCsv, buildKevCsv } = require('../src/intel/stix-exporter');

test('buildStixBundle produce un Bundle STIX 2.1 válido con relaciones', () => {
    const bundle = buildStixBundle({
        ransomware: [{ victim: 'Acme', group: 'LockBit', country: 'ES', activity: 'Energy', attackDate: '2026-12-20' }],
        kev: [{ cveID: 'CVE-2026-1234', vendorProject: 'Vendor', product: 'Prod', vulnerabilityName: 'SQLi' }],
        breaches: [{ name: 'Test', title: 'Test', breachDate: '2025-01-01', pwnCount: 100, severity: 'CRITICAL', severityLabel: 'Crítica', dataClasses: ['Passwords'] }]
    });

    assert.equal(bundle.type, 'bundle');
    assert.ok(bundle.objects.some(o => o.type === 'threat-actor' && o.spec_version === '2.1'));
    assert.ok(bundle.objects.some(o => o.type === 'identity'));
    assert.ok(bundle.objects.some(o => o.type === 'relationship' && o.relationship_type === 'targets'));
    assert.ok(bundle.objects.some(o => o.type === 'vulnerability' && o.name === 'CVE-2026-1234'));
    assert.ok(bundle.objects.some(o => o.type === 'report'));
});

test('exportadores CSV incluyen BOM UTF-8 y protegen fórmulas', () => {
    const csv = buildBreachesCsv([{ title: '=cmd|calc', domain: 'x.com', breachDate: '2026-01-01', pwnCount: 1, severityLabel: 'Crítica', score: 90, mustChangePassword: true, classifiedDataClasses: [{ es: 'Contraseñas' }], securityLinks: {} }]);
    assert.ok(csv.startsWith('\uFEFF'));
    assert.ok(csv.includes("'=cmd|calc"));

    assert.ok(buildRansomwareCsv([{ victim: 'V', group: 'G', country: 'ES', activity: 'IT', attackDate: '2026-12-01', domain: '', description: '' }]).includes('Víctima'));
    assert.ok(buildKevCsv([{ cveID: 'CVE-1', vendorProject: 'A', product: 'B', dateAdded: '', dueDate: '', epss: 0.5, knownRansomwareCampaignUse: 'Known', vulnerabilityName: 'X' }]).includes('50.0'));
});
