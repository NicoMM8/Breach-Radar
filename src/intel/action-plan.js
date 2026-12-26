/**
 * @fileoverview Generador de Plan de Acción personalizado a partir de los servicios
 * seleccionados por el usuario y el catálogo real de brechas.
 */

const { SEVERITY_RANK } = require('./severity-engine');
const { resolveSecurityLinks } = require('./password-links');

function normalizeToken(value) {
    return String(value || '')
        .toLowerCase()
        .trim()
        .replace(/^https?:\/\//, '')
        .replace(/^www\./, '')
        .replace(/\/.*$/, '');
}

function matchesService(breach, queryToken) {
    if (!queryToken) return false;
    const domain = normalizeToken(breach.domain);
    const title = String(breach.title || '').toLowerCase();
    const name = String(breach.name || '').toLowerCase();

    if (domain && (domain === queryToken || domain.startsWith(`${queryToken}.`) || domain.includes(queryToken))) {
        return true;
    }
    if (name === queryToken || title === queryToken) return true;
    if (queryToken.length >= 3 && (title.includes(queryToken) || name.includes(queryToken))) {
        return true;
    }
    return false;
}

/**
 * Construye un plan de respuesta ordenado por urgencia para los servicios indicados.
 * @param {string[]} userServices Lista de nombres o dominios (máx. 100).
 * @param {Array} breaches Catálogo de brechas enriquecido.
 */
function buildActionPlan(userServices = [], breaches = []) {
    const cleaned = Array.from(new Set(
        (Array.isArray(userServices) ? userServices : [])
            .map(s => String(s || '').trim())
            .filter(Boolean)
            .slice(0, 100)
    ));

    const immediate = [];
    const high = [];
    const monitor = [];
    const clean = [];

    for (const rawService of cleaned) {
        const token = normalizeToken(rawService);
        const matches = breaches
            .filter(b => matchesService(b, token))
            .sort((a, b) => {
                const rankDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
                if (rankDiff !== 0) return rankDiff;
                return String(b.breachDate || '').localeCompare(String(a.breachDate || ''));
            });

        if (matches.length === 0) {
            const links = resolveSecurityLinks(token.includes('.') ? token : '', rawService);
            clean.push({
                service: rawService,
                status: 'NO_PUBLIC_BREACH',
                message: 'Sin brechas públicas verificadas en el catálogo HIBP actual.',
                securityLinks: links
            });
            continue;
        }

        const worst = matches[0];
        const allDataClasses = new Map();
        let mustChangePassword = false;
        const recommendations = new Set();

        for (const m of matches) {
            if (m.mustChangePassword) mustChangePassword = true;
            for (const dc of (m.classifiedDataClasses || [])) {
                if (!allDataClasses.has(dc.raw)) allDataClasses.set(dc.raw, dc);
            }
            for (const rec of (m.recommendations || [])) {
                recommendations.add(rec);
            }
        }

        const item = {
            id: worst.name || rawService,
            service: rawService,
            title: worst.title || rawService,
            domain: worst.domain || '',
            severity: worst.severity,
            severityLabel: worst.severityLabel,
            score: worst.score,
            mustChangePassword,
            breachesCount: matches.length,
            latestBreachDate: matches
                .map(m => m.breachDate || '')
                .sort()
                .reverse()[0] || '',
            breachNames: matches.map(m => `${m.title} (${m.breachDate || 's/f'})`),
            exposedData: Array.from(allDataClasses.values()),
            recommendations: Array.from(recommendations),
            securityLinks: worst.securityLinks || resolveSecurityLinks(worst.domain, worst.title)
        };

        if (worst.severity === 'CRITICAL' || mustChangePassword) {
            immediate.push(item);
        } else if (worst.severity === 'HIGH') {
            high.push(item);
        } else {
            monitor.push(item);
        }
    }

    const byScoreDesc = (a, b) => (b.score || 0) - (a.score || 0);
    immediate.sort(byScoreDesc);
    high.sort(byScoreDesc);
    monitor.sort(byScoreDesc);

    return {
        generatedAt: new Date().toISOString(),
        summary: {
            requestedServices: cleaned.length,
            immediateCount: immediate.length,
            highCount: high.length,
            monitorCount: monitor.length,
            cleanCount: clean.length
        },
        immediate,
        high,
        monitor,
        clean
    };
}

module.exports = {
    buildActionPlan,
    matchesService,
    normalizeToken
};
