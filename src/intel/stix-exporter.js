/**
 * @fileoverview Exportadores STIX 2.1 (JSON Bundle) y CSV (RFC 4180 + anti-formula).
 */

const crypto = require('crypto');
const { sanitizeCsvCell } = require('../utils/security');

function stableStixId(type, seed) {
    const hash = crypto.createHash('sha256').update(`${type}:${seed}`).digest('hex');
    const uuid = [
        hash.slice(0, 8),
        hash.slice(8, 12),
        '4' + hash.slice(13, 16),
        'a' + hash.slice(17, 20),
        hash.slice(20, 32)
    ].join('-');
    return `${type}--${uuid}`;
}

/**
 * Construye un Bundle STIX 2.1 válido correlacionando grupos ransomware,
 * víctimas recientes, vulnerabilidades CISA KEV y brechas verificadas.
 */
function buildStixBundle({ ransomware = [], kev = [], breaches = [] } = {}) {
    const now = new Date().toISOString();
    const objects = [];
    const seenIds = new Set();

    function pushUnique(obj) {
        if (!seenIds.has(obj.id)) {
            seenIds.add(obj.id);
            objects.push(obj);
        }
    }

    for (const item of ransomware.slice(0, 100)) {
        const groupName = item.group || 'unknown-group';
        const victimName = item.victim || 'unknown-victim';
        const actorId = stableStixId('threat-actor', groupName.toLowerCase());

        pushUnique({
            type: 'threat-actor',
            spec_version: '2.1',
            id: actorId,
            created: now,
            modified: now,
            name: groupName,
            threat_actor_types: ['crime-syndicate'],
            description: `Grupo ransomware rastreado vía Ransomware.live.`
        });

        const identityId = stableStixId('identity', `${victimName}:${item.country || 'XX'}`.toLowerCase());
        pushUnique({
            type: 'identity',
            spec_version: '2.1',
            id: identityId,
            created: now,
            modified: now,
            name: victimName,
            identity_class: 'organization',
            sectors: item.activity ? [item.activity.toLowerCase()] : [],
            description: item.country ? `País: ${item.country}` : undefined
        });

        const relId = stableStixId('relationship', `${actorId}:targets:${identityId}`);
        pushUnique({
            type: 'relationship',
            spec_version: '2.1',
            id: relId,
            created: now,
            modified: now,
            relationship_type: 'targets',
            source_ref: actorId,
            target_ref: identityId,
            description: item.attackDate ? `Fecha reportada: ${item.attackDate}` : undefined
        });
    }

    for (const vuln of kev.slice(0, 100)) {
        const cveId = vuln.cveID || 'CVE-UNKNOWN';
        const vulnId = stableStixId('vulnerability', cveId.toUpperCase());
        pushUnique({
            type: 'vulnerability',
            spec_version: '2.1',
            id: vulnId,
            created: now,
            modified: now,
            name: cveId,
            description: `${vuln.vendorProject || ''} ${vuln.product || ''} — ${vuln.vulnerabilityName || ''}`.trim(),
            external_references: [
                {
                    source_name: 'cve',
                    external_id: cveId,
                    url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`
                }
            ]
        });
    }

    for (const breach of breaches.slice(0, 100)) {
        const reportId = stableStixId('report', breach.name || breach.title);
        pushUnique({
            type: 'report',
            spec_version: '2.1',
            id: reportId,
            created: now,
            modified: now,
            name: `Brecha: ${breach.title}`,
            published: breach.breachDate ? `${breach.breachDate}T00:00:00.000Z` : now,
            report_types: ['threat-report'],
            description: `Severidad: ${breach.severityLabel} | Cuentas afectadas: ${breach.pwnCount} | Datos: ${(breach.dataClasses || []).join(', ')}`,
            labels: [`severity-${String(breach.severity || 'low').toLowerCase()}`],
            object_refs: []
        });
    }

    return {
        type: 'bundle',
        id: `bundle--${crypto.randomUUID()}`,
        objects
    };
}

function toCsvDocument(headers, rows) {
    const headerLine = headers.map(sanitizeCsvCell).join(',');
    const bodyLines = rows.map(row => row.map(sanitizeCsvCell).join(','));
    return `\uFEFF${[headerLine, ...bodyLines].join('\r\n')}\r\n`;
}

function buildBreachesCsv(breaches = []) {
    return toCsvDocument(
        ['Empresa', 'Dominio', 'Fecha', 'Cuentas Afectadas', 'Severidad', 'Score', 'Cambiar Contraseña', 'Datos Filtrados', 'Enlace Seguridad'],
        breaches.map(b => [
            b.title,
            b.domain,
            b.breachDate,
            b.pwnCount,
            b.severityLabel,
            b.score,
            b.mustChangePassword ? 'SI' : 'NO',
            (b.classifiedDataClasses || []).map(d => d.es).join('; '),
            b.securityLinks?.passwordUrl || ''
        ])
    );
}

function buildRansomwareCsv(items = []) {
    return toCsvDocument(
        ['Víctima', 'Grupo', 'País', 'Sector', 'Fecha Ataque', 'Dominio', 'Resumen'],
        items.map(r => [
            r.victim,
            r.group,
            r.country,
            r.activity,
            r.attackDate,
            r.domain,
            r.description
        ])
    );
}

function buildKevCsv(items = []) {
    return toCsvDocument(
        ['CVE', 'Fabricante', 'Producto', 'Fecha Añadido', 'Fecha Límite', 'EPSS (%)', 'Estado Parche', 'Usado en Ransomware', 'Descripción'],
        items.map(k => [
            k.cveID,
            k.vendorProject,
            k.product,
            k.dateAdded,
            k.dueDate,
            typeof k.epss === 'number' ? (k.epss * 100).toFixed(1) : '',
            k.patchStatusLabelEs || '',
            k.ransomwareLabelEs || k.knownRansomwareCampaignUse,
            k.vulnerabilityName
        ])
    );
}

function buildNvdCsv(items = []) {
    return toCsvDocument(
        ['CVE', 'Publicado', 'CVSS', 'Gravedad', 'Estado Análisis', 'Estado Parche', 'CWE', 'Resumen'],
        items.map(c => [
            c.cveID,
            c.published,
            typeof c.cvssScore === 'number' ? c.cvssScore.toFixed(1) : '',
            c.severityLabel,
            c.vulnStatusEs,
            c.patchStatusLabelEs,
            c.cwe,
            c.summaryEs
        ])
    );
}

function buildPhishingCsv(items = []) {
    return toCsvDocument(
        ['URL Desarmada', 'Dominio Desarmado', 'Marca Objetivo', 'País', 'Tipo'],
        items.map(p => [
            p.defangedUrl,
            p.defangedDomain,
            p.targetBrand,
            p.countryNameEs,
            p.attackTypeLabelEs
        ])
    );
}

function buildIncibeVulnsCsv(items = []) {
    return toCsvDocument(
        ['CVE', 'Publicado', 'CVSS 3.1', 'Gravedad', 'Tipo (CWE)', 'Vector CVSS', 'Enlace INCIBE', 'Resumen'],
        items.map(v => [
            v.cveID,
            v.publishedDate || v.pubDate || '',
            typeof v.cvssScore === 'number' ? v.cvssScore.toFixed(1) : '',
            v.severityLabel || '',
            v.cwe || '',
            v.cvssVector || '',
            v.link || '',
            v.summaryEs || ''
        ])
    );
}

module.exports = {
    stableStixId,
    buildStixBundle,
    buildBreachesCsv,
    buildRansomwareCsv,
    buildKevCsv,
    buildNvdCsv,
    buildPhishingCsv,
    buildIncibeVulnsCsv
};
