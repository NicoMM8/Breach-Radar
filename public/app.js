(function () {
    'use strict';

    const STORAGE_SERVICES_KEY = 'vigia_services_v1';
    const STORAGE_DONE_KEY = 'vigia_done_v1';
    const STORAGE_THEME_KEY = 'vigia_theme_v1';

    const VIEW_META = {
        breaches: [
            'Registro público de brechas',
            'Consulta qué tipo de datos se expuso en cada incidente, su gravedad real y dónde cambiar la contraseña. Solo metadatos públicos, sin datos personales robados.'
        ],
        plan: [
            'Mi plan de contraseñas',
            'Selecciona las plataformas que usas para obtener una lista ordenada por urgencia y comprueba claves de forma privada mediante k-Anonymity.'
        ],
        radar: [
            'Ciberataques recientes',
            'Ranking global de países más atacados, vectores de amenaza y filtros por tipo (ransomware, phishing activo, botnets/C2, avisos INCIBE), país y mes.'
        ],
        cves: [
            'Vulnerabilidades (CVE)',
            'Consulta fallos recién descubiertos (NVD), el catálogo oficial de INCIBE-CERT España y las vulnerabilidades explotadas activamente (CISA KEV).'
        ],
        exports: [
            'Informes y exportación',
            'Descarga los registros en formato STIX 2.1 o CSV compatible con hojas de cálculo en español.'
        ]
    };

    const CACHE_LABELS = {
        'hibp-breaches': 'Brechas públicas (HIBP)',
        'ransomware-es': 'Ransomware España',
        'cisa-kev': 'Vulnerabilidades CISA KEV + EPSS',
        'nvd-recent': 'CVEs recientes (NVD)',
        'openphish': 'Phishing activo (OpenPhish)',
        'feodo-c2': 'Botnets / C2 (Feodo Tracker)',
        'incibe-alerts': 'Alertas INCIBE-CERT',
        'incibe-vulns': 'Vulnerabilidades INCIBE-CERT'
    };

    const prefersReducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const state = {
        breachOffset: 0,
        breachLimit: 20,
        breachTotal: 0,
        breachSeverity: '',
        breachCountry: 'ALL',
        breachSinceYear: '2025',
        breachQuery: '',
        breachMustChange: false,
        breachesLoaded: false,
        openBreachId: null,

        radarType: 'ransomware',
        radarCountry: 'ALL',
        radarMonth: '',
        radarQuery: '',
        radarOffset: 0,
        radarLimit: 40,
        radarTotal: 0,
        radarLoaded: false,

        cveLoaded: false,
        nvdOffset: 0,
        nvdLimit: 25,
        nvdTotal: 0,
        openCveId: null,

        incibeVulnOffset: 0,
        incibeVulnLimit: 25,
        incibeVulnTotal: 0,
        openIncibeVulnId: null,

        kevOffset: 0,
        kevLimit: 40,
        kevTotal: 0,

        lastGroups: null,
        lastSectors: null,
        lastTrend: null,

        popularServices: [],
        supportedCountries: [],
        selectedServices: loadJsonStorage(STORAGE_SERVICES_KEY, ['LinkedIn', 'Adobe', 'Dropbox', 'Canva', 'Ticketmaster']),
        doneItems: loadJsonStorage(STORAGE_DONE_KEY, {}),
        overview: null
    };

    function loadJsonStorage(key, fallback) {
        try {
            const raw = localStorage.getItem(key);
            return raw ? JSON.parse(raw) : fallback;
        } catch {
            return fallback;
        }
    }

    function saveJsonStorage(key, value) {
        try {
            localStorage.setItem(key, JSON.stringify(value));
        } catch {
            // Ignorar si almacenamiento local no está disponible
        }
    }

    function el(tag, props = {}, children = []) {
        const node = document.createElement(tag);
        for (const [k, v] of Object.entries(props)) {
            if (k === 'className') node.className = v;
            else if (k === 'textContent') node.textContent = v;
            else if (k === 'href') {
                if (typeof v === 'string' && /^https?:\/\//i.test(v)) {
                    node.href = v;
                    node.target = '_blank';
                    node.rel = 'noopener noreferrer';
                }
            } else if (k.startsWith('on') && typeof v === 'function') {
                node.addEventListener(k.slice(2).toLowerCase(), v);
            } else if (v !== null && v !== undefined) {
                node.setAttribute(k, String(v));
            }
        }
        for (const child of (Array.isArray(children) ? children : [children])) {
            if (child === null || child === undefined) continue;
            node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
        }
        return node;
    }

    function svgIcon(paths, size = 14) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('width', String(size));
        svg.setAttribute('height', String(size));
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '1.8');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');
        for (const d of paths) {
            const p = document.createElementNS(ns, 'path');
            p.setAttribute('d', d);
            svg.appendChild(p);
        }
        return svg;
    }

    function formatNum(n) {
        return Number(n || 0).toLocaleString('es-ES');
    }

    const shortDateFmt = new Intl.DateTimeFormat('es-ES', { day: '2-digit', month: 'short', year: 'numeric' });
    function formatDateEs(raw) {
        if (!raw) return '—';
        const str = String(raw).slice(0, 10);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(str)) return String(raw).slice(0, 16);
        const d = new Date(`${str}T12:00:00Z`);
        if (Number.isNaN(d.getTime())) return str;
        return shortDateFmt.format(d);
    }

    function animateCounter(id, target) {
        const node = document.getElementById(id);
        if (!node) return;
        const finalVal = Number(target) || 0;
        if (prefersReducedMotion || finalVal === 0) {
            node.textContent = formatNum(finalVal);
            return;
        }
        const duration = 500;
        const start = performance.now();
        function frame(now) {
            const t = Math.min((now - start) / duration, 1);
            const eased = 1 - Math.pow(1 - t, 3);
            node.textContent = formatNum(Math.round(eased * finalVal));
            if (t < 1) requestAnimationFrame(frame);
        }
        requestAnimationFrame(frame);
    }

    function applyTheme(theme) {
        const valid = theme === 'dark' ? 'dark' : 'light';
        document.documentElement.setAttribute('data-theme', valid);
        saveJsonStorage(STORAGE_THEME_KEY, valid);
        if (state.overview) drawOverviewCharts(state.overview, state.lastGroups, state.lastSectors, state.lastTrend);
    }

    function updateNavIndicator() {
        const nav = document.getElementById('primaryNav');
        const active = nav.querySelector('.nav-tab.active');
        const indicator = document.getElementById('navIndicator');
        if (!active || !indicator) return;
        const navRect = nav.getBoundingClientRect();
        const actRect = active.getBoundingClientRect();
        indicator.style.width = `${actRect.width}px`;
        indicator.style.transform = `translateX(${actRect.left - navRect.left + nav.scrollLeft}px)`;
    }

    function switchView(viewName) {
        document.querySelectorAll('.nav-tab').forEach(b => {
            b.classList.toggle('active', b.getAttribute('data-view') === viewName);
        });
        document.querySelectorAll('.view').forEach(v => {
            v.classList.toggle('active', v.id === `view-${viewName}`);
        });
        updateNavIndicator();

        const meta = VIEW_META[viewName] || VIEW_META.breaches;
        document.getElementById('viewTitle').textContent = meta[0];
        document.getElementById('viewSubtitle').textContent = meta[1];

        if (viewName === 'breaches' && !state.breachesLoaded) {
            state.breachesLoaded = true;
            loadBreaches();
        }
        if (viewName === 'radar' && !state.radarLoaded) {
            state.radarLoaded = true;
            loadRadarData();
        }
        if (viewName === 'cves' && !state.cveLoaded) {
            state.cveLoaded = true;
            loadNvdCves();
            loadIncibeVulns();
            loadKev();
        }
        if (viewName === 'plan') {
            renderServiceSelectors();
            if (state.selectedServices.length > 0) generatePlan();
        }
    }

    async function apiGet(url) {
        const res = await fetch(url);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
    }

    function populateCountrySelect(selectEl, countries) {
        const current = selectEl.value || 'ALL';
        selectEl.textContent = '';
        selectEl.appendChild(el('option', { value: 'ALL', textContent: 'Todos los países' }));
        for (const c of countries) {
            selectEl.appendChild(el('option', { value: c.code, textContent: c.name }));
        }
        if (Array.from(selectEl.options).some(o => o.value === current)) {
            selectEl.value = current;
        }
    }

    async function loadOverview() {
        const data = await apiGet('/api/overview');
        state.overview = data;
        state.popularServices = data.popularServices || [];
        state.supportedCountries = data.supportedCountries || [];

        if (!state.radarMonth && data.currentMonth) {
            state.radarMonth = data.currentMonth;
            const monthInput = document.getElementById('radarMonthInput');
            if (monthInput) monthInput.value = data.currentMonth;
        }

        populateCountrySelect(document.getElementById('radarCountrySelect'), state.supportedCountries);

        animateCounter('kpiBreaches', data.breachesRecentTotal ?? data.breachesTotal);
        document.getElementById('kpiMustChange').textContent = `${formatNum(data.breachesTotal)} histórico · ${formatNum(data.mustChangePasswordCount)} cambiar clave`;
        animateCounter('kpiRwGlobal', data.ransomwareGlobalTotal);
        document.getElementById('kpiRwEs').textContent = `${formatNum(data.ransomwareEsTotal)} en histórico España`;
        animateCounter('kpiPhish', (data.openPhishTotal || 0) + (data.feodoTotal || 0));
        document.getElementById('kpiFeodo').textContent = `${formatNum(data.openPhishTotal)} phishing · ${formatNum(data.feodoTotal)} C2`;
        animateCounter('kpiNvd', data.nvdRecentTotal);
        document.getElementById('kpiNvdUnpatched').textContent = (data.nvdAnalyzedUnpatchedCount || 0) > 0
            ? `${formatNum(data.nvdAnalyzedUnpatchedCount)} sin parche · ${formatNum(data.nvdAnalyzingCount || 0)} en análisis`
            : `${formatNum(data.nvdAnalyzingCount || data.nvdUnpatchedCount)} en análisis inicial · ${formatNum(data.incibeVulnsTotal || 0)} INCIBE`;
        animateCounter('kpiKev', data.kevTotal);
        document.getElementById('kpiKevNoPatch').textContent = `${formatNum(data.kevNoPatchCount)} solo mitigación`;
        document.getElementById('syncStatus').textContent = 'Fuentes actualizadas';

        const badge = document.getElementById('incibeVulnBadge');
        if (badge) badge.textContent = data.incibeVulnsTotal ? formatNum(data.incibeVulnsTotal) : '';

        state.lastTrend = data.dailyTrend || data.statsGlobal?.dailyTrend || null;
        renderCacheStatus(data.cache || {});
        renderCountryRanking(data);
        renderThreatVectors(data);
        drawOverviewCharts(data, state.lastGroups, state.lastSectors, state.lastTrend);
        renderServiceSelectors();
    }

    function activateCveSubtab(target) {
        document.querySelectorAll('#cveSubtabs .subtab').forEach(t => {
            t.classList.toggle('active', t.getAttribute('data-ctab') === target);
        });
        document.querySelectorAll('#view-cves .tab-panel').forEach(p => {
            p.classList.toggle('active', p.id === `ctab-${target}`);
        });
    }

    function selectRadarCountry(code) {
        const clean = code || 'ALL';
        state.radarCountry = clean;
        state.radarOffset = 0;

        if (clean !== 'ALL') {
            state.radarMonth = '';
        } else {
            state.radarMonth = state.overview?.currentMonth || '';
        }
        const monthInput = document.getElementById('radarMonthInput');
        if (monthInput) monthInput.value = state.radarMonth;

        const sel = document.getElementById('radarCountrySelect');
        if (sel) {
            if (clean !== 'ALL' && !Array.from(sel.options).some(o => o.value === clean)) {
                const name = state.overview?.countryRanking?.countries?.find(c => c.code === clean)?.name || clean;
                sel.appendChild(el('option', { value: clean, textContent: name }));
            }
            sel.value = clean;
        }

        if (state.overview) renderCountryRanking(state.overview);
        loadRadarData();
    }

    function renderCountryRanking(overview) {
        const list = document.getElementById('countryRankingList');
        const meta = document.getElementById('countryRankingMeta');
        const clearBtn = document.getElementById('clearCountryRankBtn');
        if (!list) return;

        const ranking = overview?.countryRanking || { totalGeolocated: 0, countries: [] };
        if (meta) meta.textContent = `${formatNum(ranking.totalGeolocated)} incidentes geolocalizados`;
        if (clearBtn) clearBtn.style.display = state.radarCountry !== 'ALL' ? 'inline-flex' : 'none';

        list.textContent = '';
        if (!ranking.countries || ranking.countries.length === 0) {
            list.appendChild(el('p', { className: 'hint-text', textContent: 'Sin incidentes geolocalizados disponibles.' }));
            return;
        }

        const maxCount = Math.max(...ranking.countries.map(c => c.total), 1);
        ranking.countries.forEach((country, idx) => {
            const isActive = state.radarCountry === country.code;
            const widthPct = Math.max(4, Math.round((country.total / maxCount) * 100));
            const pctText = `${Number(country.sharePct || 0).toFixed(1).replace('.', ',')} %`;
            const bd = country.breakdown || {};
            const title = `${country.name}: ${bd.ransomware || 0} ransomware, ${bd.phishing || 0} phishing, ${bd.botnet || 0} C2, ${bd.incibe || 0} avisos INCIBE`;

            const btn = el('button', {
                type: 'button',
                className: `rank-row ${isActive ? 'is-active' : ''}`,
                role: 'listitem',
                title,
                'aria-pressed': String(isActive),
                onclick: () => selectRadarCountry(isActive ? 'ALL' : country.code)
            }, [
                el('span', { className: 'rank-pos', textContent: String(idx + 1).padStart(2, '0') }),
                el('span', { className: 'rank-country' }, [
                    el('span', { className: 'rank-iso', textContent: country.code }),
                    el('span', { className: 'rank-name', textContent: country.name })
                ]),
                el('span', { className: 'rank-bar', 'aria-hidden': 'true' }, [
                    el('span', { className: 'rank-fill', style: `width:${widthPct}%` })
                ]),
                el('span', { className: 'rank-metric' }, [
                    el('strong', { textContent: formatNum(country.total) }),
                    el('span', { textContent: pctText })
                ])
            ]);
            list.appendChild(btn);
        });
    }

    function renderThreatVectors(overview) {
        const list = document.getElementById('threatVectorList');
        if (!list) return;
        list.textContent = '';

        const vectors = overview?.threatVectors || [];
        if (vectors.length === 0) {
            list.appendChild(el('p', { className: 'hint-text', textContent: 'Sin datos de vectores disponibles.' }));
            return;
        }

        const maxCount = Math.max(...vectors.map(v => v.count), 1);
        for (const v of vectors) {
            const widthPct = Math.max(v.count > 0 ? 3 : 0, Math.round((v.count / maxCount) * 100));
            const pctText = `${Number(v.sharePct || 0).toFixed(1).replace('.', ',')} %`;

            const row = el('button', {
                type: 'button',
                className: 'vector-row',
                onclick: () => {
                    const target = v.actionTarget || {};
                    if (target.view === 'cves') {
                        switchView('cves');
                        if (target.cveTab) activateCveSubtab(target.cveTab);
                        return;
                    }
                    if (target.radarType) {
                        state.radarType = target.radarType;
                        state.radarOffset = 0;
                        document.querySelectorAll('#attackTypeChips .seg-btn').forEach(b => {
                            b.classList.toggle('active', b.getAttribute('data-type') === target.radarType);
                        });
                        loadRadarData();
                    }
                }
            }, [
                el('div', { className: 'vector-top' }, [
                    el('span', { className: 'vector-title-wrap' }, [
                        el('span', { className: 'vector-title', textContent: v.labelEs }),
                        el('span', { className: 'vector-source', textContent: v.sourceLabel })
                    ]),
                    el('span', { className: 'rank-metric' }, [
                        el('strong', { textContent: formatNum(v.count) }),
                        el('span', { textContent: pctText })
                    ])
                ]),
                el('span', { className: 'vector-desc', textContent: v.descriptionEs }),
                el('span', { className: 'vector-bar', 'aria-hidden': 'true' }, [
                    el('span', { className: `vector-fill vector-fill-${v.id}`, style: `width:${widthPct}%` })
                ])
            ]);
            list.appendChild(row);
        }
    }

    function renderCacheStatus(cache) {
        const box = document.getElementById('cacheStatusList');
        box.textContent = '';
        const entries = Object.entries(cache);
        if (entries.length === 0) {
            box.appendChild(el('div', { className: 'cache-item', textContent: 'Sin caché local.' }));
            return;
        }
        for (const [key, info] of entries) {
            const kb = ((info.bytes || 0) / 1024).toFixed(1);
            let label = CACHE_LABELS[key] || key;
            if (key.startsWith('ransomware-country-')) label = `Ransomware (${key.slice(-2)})`;
            if (key.startsWith('ransomware-month-')) label = `Ransomware (${key.slice(-7)})`;
            box.appendChild(el('div', { className: 'cache-item' }, [
                el('strong', { textContent: label }),
                el('div', { className: 'mono-meta', textContent: `${formatDateEs(info.updatedAt)} · ${kb} KB` })
            ]));
        }
    }

    function drawBarChart(canvasId, rows) {
        const canvas = document.getElementById(canvasId);
        if (!canvas) return;
        const styles = getComputedStyle(document.documentElement);
        const ink2 = styles.getPropertyValue('--ink-2').trim() || '#475569';
        const ink = styles.getPropertyValue('--ink').trim() || '#0f172a';
        const track = styles.getPropertyValue('--surface-hover').trim() || '#eef2f7';
        const fontBody = styles.getPropertyValue('--font-body').trim() || 'sans-serif';

        const dpr = window.devicePixelRatio || 1;
        const cssW = canvas.clientWidth || 520;
        const cssH = 220;
        canvas.width = Math.round(cssW * dpr);
        canvas.height = Math.round(cssH * dpr);
        const ctx = canvas.getContext('2d');
        ctx.scale(dpr, dpr);
        ctx.clearRect(0, 0, cssW, cssH);

        if (!rows || rows.length === 0) {
            ctx.fillStyle = ink2;
            ctx.font = `13px ${fontBody}`;
            ctx.fillText('Sin datos disponibles para este filtro', 12, 36);
            return;
        }

        const maxVal = Math.max(...rows.map(r => r.value), 1);
        const padLeft = 118;
        const padRight = 56;
        const top = 12;
        const rowH = Math.min(30, (cssH - top - 8) / rows.length);

        rows.forEach((row, idx) => {
            const y = top + idx * rowH;
            const availW = Math.max(40, cssW - padLeft - padRight);
            const barW = Math.max(4, (availW * row.value) / maxVal);

            ctx.fillStyle = ink2;
            ctx.font = `600 12px ${fontBody}`;
            ctx.textAlign = 'right';
            const lbl = String(row.label).length > 16 ? `${String(row.label).slice(0, 15)}…` : row.label;
            ctx.fillText(lbl, padLeft - 10, y + rowH * 0.56);

            ctx.fillStyle = track;
            ctx.fillRect(padLeft, y + 6, availW, rowH - 12);

            ctx.fillStyle = row.color;
            ctx.fillRect(padLeft, y + 6, barW, rowH - 12);

            ctx.fillStyle = ink;
            ctx.font = '600 12px "JetBrains Mono", monospace';
            ctx.textAlign = 'left';
            ctx.fillText(formatNum(row.value), padLeft + barW + 8, y + rowH * 0.56);
        });
    }

    function drawDailyTrendChart(canvasId, trend) {
        const canvas = document.getElementById(canvasId);
        const meta = document.getElementById('trendChartMeta');
        if (!canvas) return;

        const styles = getComputedStyle(document.documentElement);
        const ink2 = styles.getPropertyValue('--ink-2').trim() || '#475569';
        const ink3 = styles.getPropertyValue('--ink-3').trim() || '#64748b';
        const border = styles.getPropertyValue('--border').trim() || '#dce2ea';
        const accent = styles.getPropertyValue('--accent').trim() || '#1e3a8a';
        const accentSoft = styles.getPropertyValue('--accent-soft').trim() || 'rgba(30, 58, 138, 0.16)';
        const crit = styles.getPropertyValue('--crit').trim() || '#b91c1c';
        const fontBody = styles.getPropertyValue('--font-body').trim() || 'sans-serif';

        const dpr = window.devicePixelRatio || 1;
        const cssW = canvas.clientWidth || 1040;
        const cssH = 190;
        canvas.width = Math.round(cssW * dpr);
        canvas.height = Math.round(cssH * dpr);
        const ctx = canvas.getContext('2d');
        ctx.scale(dpr, dpr);
        ctx.clearRect(0, 0, cssW, cssH);

        const series = Array.isArray(trend?.series) ? trend.series : [];
        if (series.length === 0 || (trend?.total || 0) === 0) {
            if (meta) meta.textContent = 'Sin datos en los últimos 30 días';
            ctx.fillStyle = ink2;
            ctx.font = `13px ${fontBody}`;
            ctx.fillText('No hay incidentes registrados en esta ventana de 30 días.', 12, 36);
            return;
        }

        if (meta) {
            const peakText = trend.peak && trend.peak.count > 0
                ? ` · pico: ${formatNum(trend.peak.count)} el ${trend.peak.label}`
                : '';
            meta.textContent = `${formatNum(trend.total)} ataques (30 días)${peakText}`;
        }

        const padLeft = 40;
        const padRight = 18;
        const padTop = 20;
        const padBottom = 30;
        const plotW = Math.max(100, cssW - padLeft - padRight);
        const plotH = cssH - padTop - padBottom;
        const maxVal = Math.max(...series.map(p => p.count), 1);
        const yTicks = 3;

        ctx.font = '500 11px "JetBrains Mono", monospace';
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';
        for (let i = 0; i <= yTicks; i += 1) {
            const val = Math.round((maxVal * i) / yTicks);
            const y = padTop + plotH - (plotH * i) / yTicks;
            ctx.strokeStyle = border;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(padLeft, y);
            ctx.lineTo(cssW - padRight, y);
            ctx.stroke();

            ctx.fillStyle = ink3;
            ctx.fillText(String(val), padLeft - 8, y);
        }

        const stepX = plotW / series.length;
        const barW = Math.max(4, Math.min(20, stepX * 0.56));
        const points = [];

        series.forEach((pt, idx) => {
            const cx = padLeft + stepX * idx + stepX / 2;
            const bh = pt.count > 0 ? Math.max(3, (pt.count / maxVal) * plotH) : 0;
            const y = padTop + plotH - bh;
            const isPeak = trend.peak && pt.date === trend.peak.date && pt.count > 0;

            if (bh > 0) {
                ctx.fillStyle = isPeak ? crit : accentSoft;
                ctx.fillRect(cx - barW / 2, y, barW, bh);
            }
            points.push({ x: cx, y, pt, isPeak });
        });

        ctx.strokeStyle = accent;
        ctx.lineWidth = 2;
        ctx.beginPath();
        points.forEach((p, idx) => {
            if (idx === 0) ctx.moveTo(p.x, p.y);
            else ctx.lineTo(p.x, p.y);
        });
        ctx.stroke();

        points.forEach(p => {
            if (!p.isPeak) return;
            ctx.fillStyle = crit;
            ctx.beginPath();
            ctx.arc(p.x, p.y, 4, 0, Math.PI * 2);
            ctx.fill();
            ctx.font = '700 11px "JetBrains Mono", monospace';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'bottom';
            ctx.fillText(formatNum(p.pt.count), p.x, Math.max(13, p.y - 6));
        });

        ctx.fillStyle = ink3;
        ctx.font = '500 11px "JetBrains Mono", monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'top';
        const labelStep = series.length > 20 ? 5 : 2;
        series.forEach((pt, idx) => {
            if (idx % labelStep === 0 || idx === series.length - 1) {
                const cx = padLeft + stepX * idx + stepX / 2;
                ctx.fillText(pt.label, cx, padTop + plotH + 8);
            }
        });
    }

    function drawOverviewCharts(overview, customGroups = null, customSectors = null, customTrend = null) {
        const styles = getComputedStyle(document.documentElement);
        const accent = styles.getPropertyValue('--accent').trim();
        const high = styles.getPropertyValue('--high').trim();
        const sectors = (customSectors || overview.statsGlobal?.topSectors || []).slice(0, 7);
        const groups = (customGroups || overview.statsGlobal?.topGroups || []).slice(0, 7);
        const trend = customTrend || overview.dailyTrend || overview.statsGlobal?.dailyTrend || null;

        drawDailyTrendChart('dailyTrendChart', trend);
        drawBarChart('sectorsChart', sectors.map(s => ({ label: s.name, value: s.count, color: high })));
        drawBarChart('groupsChart', groups.map(g => ({ label: g.name, value: g.count, color: accent })));
    }

    async function loadBreachCountryBridge(countryCode, hibpTotal) {
        const box = document.getElementById('breachCountryBridge');
        if (!box) return;
        if (!countryCode || countryCode === 'ALL' || countryCode === 'INTL' || !/^[A-Z]{2}$/.test(countryCode)) {
            box.style.display = 'none';
            box.textContent = '';
            return;
        }

        const sel = document.getElementById('breachCountrySelect');
        const countryName = sel?.selectedOptions?.[0]?.textContent?.trim()
            || state.supportedCountries.find(c => c.code === countryCode)?.name
            || countryCode;

        try {
            const rw = await apiGet(`/api/ransomware?country=${encodeURIComponent(countryCode)}&limit=5`);
            if (state.breachCountry !== countryCode) return;

            box.textContent = '';
            box.style.display = 'block';

            const ctaBtn = el('button', {
                type: 'button',
                className: 'btn btn-primary btn-sm',
                textContent: `Ver los ${formatNum(rw.total)} ciberataques en ${countryName}`,
                onclick: () => {
                    state.radarType = 'ransomware';
                    state.radarOffset = 0;
                    state.radarLoaded = true;
                    document.querySelectorAll('#attackTypeChips .seg-btn').forEach(b => {
                        b.classList.toggle('active', b.getAttribute('data-type') === 'ransomware');
                    });
                    switchView('radar');
                    selectRadarCountry(countryCode);
                }
            });

            box.appendChild(el('div', { className: 'bridge-head' }, [
                el('h3', {
                    className: 'bridge-title',
                    textContent: `Ciberataques y extorsión recientes en ${countryName} (${formatNum(rw.total)} registrados)`
                }),
                ctaBtn
            ]));

            box.appendChild(el('p', {
                className: 'bridge-note',
                textContent: `El catálogo inferior (Have I Been Pwned) solo incluye filtraciones con volcados públicos de cuentas verificados (${formatNum(hibpTotal)} con sede en ${countryName}; muchos servicios habituales figuran en Internacional o Estados Unidos). Para incidentes recientes contra empresas y organismos de ${countryName}, consulta el radar de ransomware:`
            }));

            if (Array.isArray(rw.items) && rw.items.length > 0) {
                box.appendChild(el('div', { className: 'bridge-preview-list' },
                    rw.items.slice(0, 5).map(r => el('div', { className: 'bridge-preview-item' }, [
                        el('div', { className: 'bridge-preview-top' }, [
                            el('span', { className: 'bridge-victim', title: r.victim, textContent: r.victim }),
                            el('span', { className: 'group-chip', textContent: r.group })
                        ]),
                        el('div', { className: 'bridge-meta' }, [
                            el('span', { textContent: r.activity || 'Sin clasificar' }),
                            el('span', { className: 'mono-meta', textContent: formatDateEs(r.attackDate) })
                        ])
                    ]))
                ));
            }
        } catch {
            if (state.breachCountry === countryCode) {
                box.style.display = 'none';
            }
        }
    }

    async function loadBreaches() {
        const params = new URLSearchParams({
            q: state.breachQuery,
            severity: state.breachSeverity,
            country: state.breachCountry,
            sinceYear: state.breachSinceYear === 'ALL' ? '' : state.breachSinceYear,
            mustChange: state.breachMustChange ? 'true' : '',
            limit: String(state.breachLimit),
            offset: String(state.breachOffset)
        });
        const data = await apiGet(`/api/breaches?${params.toString()}`);
        state.breachTotal = data.total;
        loadBreachCountryBridge(state.breachCountry, data.total);

        document.getElementById('breachCount').textContent = `${data.items.length} de ${formatNum(data.total)} incidentes`;
        const page = Math.floor(state.breachOffset / state.breachLimit) + 1;
        const totalPages = Math.max(1, Math.ceil(data.total / state.breachLimit));
        document.getElementById('pageInfo').textContent = `Página ${page} / ${totalPages}`;
        document.getElementById('prevPageBtn').disabled = state.breachOffset <= 0;
        document.getElementById('nextPageBtn').disabled = state.breachOffset + state.breachLimit >= data.total;

        const list = document.getElementById('breachList');
        list.textContent = '';

        data.items.forEach((b, idx) => {
            const id = b.name || b.title;
            const isOpen = state.openBreachId === id;
            const item = el('article', {
                className: `dossier-item ${isOpen ? 'open' : ''}`,
                style: prefersReducedMotion ? '' : `animation-delay:${Math.min(idx * 20, 200)}ms`
            });

            const previewTags = (b.classifiedDataClasses || []).slice(0, 3).map(dc =>
                el('span', { className: `tag tag-${dc.level}`, textContent: dc.es })
            );
            if ((b.classifiedDataClasses || []).length > 3) {
                previewTags.push(el('span', { className: 'tag', textContent: `+${b.classifiedDataClasses.length - 3}` }));
            }

            const isAdded = state.selectedServices.some(s =>
                s.toLowerCase() === String(b.title || '').toLowerCase() ||
                (b.domain && s.toLowerCase() === String(b.domain).toLowerCase())
            );

            const addBtn = el('button', {
                className: `btn btn-sm ${isAdded ? 'btn-added' : 'btn-outline'}`,
                textContent: isAdded ? 'En mi plan' : '+ Mi plan',
                onclick: (e) => {
                    e.stopPropagation();
                    toggleService(b.title || b.domain);
                }
            });

            const pwLink = b.securityLinks?.passwordUrl
                ? el('a', {
                    className: `btn btn-sm ${b.mustChangePassword ? 'btn-primary' : 'btn-outline'}`,
                    href: b.securityLinks.passwordUrl,
                    onclick: (e) => e.stopPropagation()
                }, [b.mustChangePassword ? 'Cambiar clave' : 'Seguridad', svgIcon(['M7 17 17 7', 'M7 7h10v10'], 12)])
                : null;

            const chevron = svgIcon(['m6 9 6 6 6-6'], 16);
            chevron.classList.add('chevron');

            const row = el('div', {
                className: 'dossier-row',
                role: 'button',
                tabindex: '0',
                'aria-expanded': String(isOpen),
                onclick: () => {
                    const willOpen = !item.classList.contains('open');
                    document.querySelectorAll('#breachList .dossier-item.open').forEach(o => {
                        o.classList.remove('open');
                        o.querySelector('.dossier-row')?.setAttribute('aria-expanded', 'false');
                    });
                    if (willOpen) {
                        item.classList.add('open');
                        row.setAttribute('aria-expanded', 'true');
                        state.openBreachId = id;
                    } else {
                        state.openBreachId = null;
                    }
                },
                onkeydown: (e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        row.click();
                    }
                }
            }, [
                el('div', {}, [
                    el('span', { className: `sev-pill sev-${b.severity}` }, [
                        el('span', { className: 'sev-dot' }),
                        `${b.severityLabel}`
                    ])
                ]),
                el('div', {}, [
                    el('div', { className: 'svc-name', textContent: b.title }),
                    el('div', { className: 'svc-domain', textContent: `${b.domain || 'sin dominio'} · ${b.countryNameEs || 'Internacional'}` })
                ]),
                el('div', { className: 'cell-mono', textContent: formatDateEs(b.breachDate) }),
                el('div', { className: 'cell-mono', textContent: formatNum(b.pwnCount) }),
                el('div', { className: 'tags' }, previewTags),
                el('div', { className: 'row-actions' }, [addBtn, pwLink, chevron])
            ]);

            const allTags = (b.classifiedDataClasses || []).map(dc =>
                el('span', { className: `tag tag-${dc.level}`, textContent: dc.es })
            );
            const recList = el('ul', { className: 'drawer-recs' },
                (b.recommendations || []).map(r => el('li', { textContent: r }))
            );
            const origDetails = b.descriptionOriginal
                ? el('details', { className: 'original-note' }, [
                    el('summary', { textContent: 'Ver nota técnica original de HIBP (inglés)' }),
                    el('p', { textContent: b.descriptionOriginal })
                ])
                : null;

            const drawer = el('div', { className: 'dossier-drawer' }, [
                el('div', { className: 'drawer-inner' }, [
                    el('div', { className: 'drawer-content' }, [
                        el('div', {}, [
                            el('p', { className: 'drawer-summary', textContent: b.summaryEs || b.description }),
                            el('div', { className: 'micro-label', style: 'margin-bottom:6px;', textContent: `Todos los datos expuestos (${allTags.length})` }),
                            el('div', { className: 'tags' }, allTags),
                            origDetails
                        ]),
                        el('div', {}, [
                            el('div', { className: 'micro-label', textContent: `Qué hacer ahora · Puntuación ${b.score}/100` }),
                            recList,
                            b.securityLinks?.twoFaGuide
                                ? el('p', { className: 'hint-text', style: 'margin-top:10px;', textContent: b.securityLinks.twoFaGuide })
                                : null
                        ])
                    ])
                ])
            ]);

            item.appendChild(row);
            item.appendChild(drawer);
            list.appendChild(item);
        });
    }

    async function loadRadarData() {
        const thead = document.getElementById('radarThead');
        const tbody = document.getElementById('radarTbody');
        const note = document.getElementById('radarNote');
        const monthInput = document.getElementById('radarMonthInput');
        thead.textContent = '';
        tbody.textContent = '';
        note.style.display = 'none';

        const isRw = state.radarType === 'ransomware';
        monthInput.style.display = isRw ? '' : 'none';
        const clearMonthBtn = document.getElementById('clearRadarMonthBtn');
        if (clearMonthBtn) {
            clearMonthBtn.style.display = (isRw && state.radarCountry !== 'ALL' && Boolean(state.radarMonth)) ? '' : 'none';
        }

        if (state.radarType === 'ransomware') {
            const params = new URLSearchParams({
                country: state.radarCountry,
                q: state.radarQuery,
                limit: String(state.radarLimit),
                offset: String(state.radarOffset)
            });
            if (state.radarMonth) params.set('month', state.radarMonth);
            const data = await apiGet(`/api/ransomware?${params.toString()}`);
            state.radarTotal = data.total;

            const countryLabel = state.supportedCountries.find(c => c.code === state.radarCountry)?.name
                || state.overview?.countryRanking?.countries?.find(c => c.code === state.radarCountry)?.name
                || state.radarCountry;
            const chartMetaText = state.radarCountry === 'ALL'
                ? `Mes ${data.month}`
                : (state.radarMonth ? `${countryLabel} · ${state.radarMonth}` : `Histórico ${countryLabel}`);
            document.getElementById('groupsChartMeta').textContent = chartMetaText;
            const sectorsMeta = document.getElementById('sectorsChartMeta');
            if (sectorsMeta) sectorsMeta.textContent = chartMetaText;

            state.lastGroups = data.stats?.topGroups || [];
            state.lastSectors = data.stats?.topSectors || [];
            state.lastTrend = data.stats?.dailyTrend || null;
            if (state.overview) drawOverviewCharts(state.overview, state.lastGroups, state.lastSectors, state.lastTrend);

            ['Fecha', 'Organización', 'Grupo', 'País', 'Sector', 'Resumen'].forEach(h => {
                thead.appendChild(el('th', { textContent: h }));
            });

            for (const r of data.items) {
                const summaryText = r.summaryEs
                    || `Incidente atribuido a ${r.group} en el sector ${r.activity || 'Sin clasificar'}${r.domain ? ` (${r.domain})` : ''}.`;
                const detailChildren = [el('span', { textContent: summaryText })];
                if (r.description) {
                    detailChildren.push(el('details', { className: 'original-note compact-note' }, [
                        el('summary', { textContent: 'Ver nota original' }),
                        el('p', { textContent: r.description })
                    ]));
                }
                tbody.appendChild(el('tr', {}, [
                    el('td', { className: 'cell-mono', textContent: formatDateEs(r.attackDate) }),
                    el('td', {}, [el('strong', { textContent: r.victim }), r.domain ? el('div', { className: 'svc-domain', textContent: r.domain }) : null]),
                    el('td', {}, [el('span', { className: 'group-chip', textContent: r.group })]),
                    el('td', { textContent: r.countryNameEs || r.country || 'Sin confirmar' }),
                    el('td', { textContent: r.activity || 'Sin clasificar' }),
                    el('td', {}, detailChildren)
                ]));
            }
            updateRadarPager(data.items.length, data.total);
            return;
        }

        if (state.radarType === 'phishing') {
            note.style.display = 'block';
            note.textContent = 'Por seguridad, todas las URLs de phishing se muestran desarmadas (hxxps:// y [.]) y no son clicables.';
            const params = new URLSearchParams({
                country: state.radarCountry,
                q: state.radarQuery,
                limit: String(state.radarLimit),
                offset: String(state.radarOffset)
            });
            const data = await apiGet(`/api/phishing?${params.toString()}`);
            state.radarTotal = data.total;

            ['Tipo', 'Marca objetivo', 'País (por dominio)', 'Dominio desarmado', 'URL desarmada'].forEach(h => {
                thead.appendChild(el('th', { textContent: h }));
            });
            for (const p of data.items) {
                tbody.appendChild(el('tr', {}, [
                    el('td', {}, [el('span', { className: 'type-chip type-phishing', textContent: 'Phishing activo' })]),
                    el('td', {}, [el('strong', { textContent: p.targetBrand })]),
                    el('td', { textContent: p.countryNameEs || 'Internacional' }),
                    el('td', { className: 'defanged-url', textContent: p.defangedDomain }),
                    el('td', { className: 'defanged-url', textContent: p.defangedUrl })
                ]));
            }
            updateRadarPager(data.items.length, data.total);
            return;
        }

        if (state.radarType === 'botnet') {
            const params = new URLSearchParams({ country: state.radarCountry, q: state.radarQuery });
            const data = await apiGet(`/api/botnets?${params.toString()}`);
            state.radarTotal = data.total;

            ['Última actividad', 'IP : Puerto', 'Malware', 'Estado', 'País', 'Red / ASN'].forEach(h => {
                thead.appendChild(el('th', { textContent: h }));
            });
            for (const b of data.items) {
                tbody.appendChild(el('tr', {}, [
                    el('td', { className: 'cell-mono', textContent: formatDateEs(b.lastOnline || b.firstSeen) }),
                    el('td', { className: 'cell-mono', textContent: `${b.ipAddress}${b.port ? `:${b.port}` : ''}` }),
                    el('td', {}, [el('span', { className: 'type-chip type-botnet', textContent: b.malware })]),
                    el('td', { textContent: b.statusEs }),
                    el('td', { textContent: b.countryNameEs }),
                    el('td', { textContent: `${b.asName || '—'}${b.asNumber ? ` (AS${b.asNumber})` : ''}` })
                ]));
            }
            updateRadarPager(data.items.length, data.total);
            return;
        }

        // 'all' o 'incibe'
        const params = new URLSearchParams({
            type: state.radarType,
            country: state.radarCountry,
            q: state.radarQuery,
            limit: String(state.radarLimit),
            offset: String(state.radarOffset)
        });
        const data = await apiGet(`/api/threats?${params.toString()}`);
        state.radarTotal = data.total;

        ['Fecha', 'Tipo', 'Objetivo / URL / Aviso', 'Actor / Marca', 'País', 'Detalle'].forEach(h => {
            thead.appendChild(el('th', { textContent: h }));
        });
        for (const item of data.items) {
            const targetCell = item.link
                ? el('td', {}, [el('a', { href: item.link, textContent: item.target })])
                : el('td', { className: item.attackType === 'phishing' ? 'defanged-url' : '', textContent: item.target });
            const detailChildren = [el('span', { textContent: (item.summaryEs || item.detail || '—').slice(0, 160) })];
            if (item.descriptionOriginal) {
                detailChildren.push(el('details', { className: 'original-note compact-note' }, [
                    el('summary', { textContent: 'Ver nota original' }),
                    el('p', { textContent: item.descriptionOriginal })
                ]));
            }
            tbody.appendChild(el('tr', {}, [
                el('td', { className: 'cell-mono', textContent: formatDateEs(item.date) }),
                el('td', {}, [el('span', { className: `type-chip type-${item.attackType}`, textContent: item.attackTypeLabelEs })]),
                targetCell,
                el('td', { textContent: item.actorOrBrand || '—' }),
                el('td', { textContent: item.countryNameEs || '—' }),
                el('td', {}, detailChildren)
            ]));
        }
        updateRadarPager(data.items.length, data.total);
    }

    function updateRadarPager(shown, total) {
        document.getElementById('radarCount').textContent = `${shown} de ${formatNum(total)} registros`;
        const page = Math.floor(state.radarOffset / state.radarLimit) + 1;
        const totalPages = Math.max(1, Math.ceil(total / state.radarLimit));
        document.getElementById('radarPageInfo').textContent = `Página ${page} / ${totalPages}`;
        document.getElementById('radarPrevBtn').disabled = state.radarOffset <= 0;
        document.getElementById('radarNextBtn').disabled = state.radarOffset + state.radarLimit >= total;
    }

    async function loadNvdCves() {
        const params = new URLSearchParams({
            q: document.getElementById('nvdSearch').value,
            patchStatus: document.getElementById('nvdPatchSelect').value,
            severity: document.getElementById('nvdSevSelect').value,
            exploitedOnly: document.getElementById('nvdExploitOnly').checked ? 'true' : '',
            limit: String(state.nvdLimit),
            offset: String(state.nvdOffset)
        });
        const data = await apiGet(`/api/cves?${params.toString()}`);
        state.nvdTotal = data.total;

        document.getElementById('nvdCount').textContent = `${data.items.length} de ${formatNum(data.total)} CVEs recientes`;
        const page = Math.floor(state.nvdOffset / state.nvdLimit) + 1;
        const totalPages = Math.max(1, Math.ceil(data.total / state.nvdLimit));
        document.getElementById('nvdPageInfo').textContent = `Página ${page} / ${totalPages}`;
        document.getElementById('nvdPrevBtn').disabled = state.nvdOffset <= 0;
        document.getElementById('nvdNextBtn').disabled = state.nvdOffset + state.nvdLimit >= data.total;

        const list = document.getElementById('nvdList');
        list.textContent = '';

        data.items.forEach(c => {
            const isOpen = state.openCveId === c.cveID;
            const sevClass = c.severity === 'UNKNOWN' ? 'MODERATE' : c.severity;
            const patchClass = c.patchStatus === 'PATCHED' ? 'LOW' : (c.patchStatus === 'UNPATCHED' ? 'CRITICAL' : 'HIGH');
            const item = el('article', { className: `dossier-item ${isOpen ? 'open' : ''}` });
            const chevron = svgIcon(['m6 9 6 6 6-6'], 16);
            chevron.classList.add('chevron');

            const row = el('div', {
                className: 'dossier-row cve-row',
                role: 'button',
                tabindex: '0',
                'aria-expanded': String(isOpen),
                onclick: () => {
                    const willOpen = !item.classList.contains('open');
                    document.querySelectorAll('#nvdList .dossier-item.open').forEach(o => o.classList.remove('open'));
                    if (willOpen) {
                        item.classList.add('open');
                        state.openCveId = c.cveID;
                    } else {
                        state.openCveId = null;
                    }
                }
            }, [
                el('div', {}, [el('span', { className: `sev-pill sev-${sevClass}` }, [el('span', { className: 'sev-dot' }), c.severityLabel])]),
                el('div', {}, [
                    el('div', { className: 'svc-name', style: 'font-family:var(--font-mono);font-size:0.9rem;', textContent: c.cveID }),
                    el('div', { className: 'svc-domain', textContent: `${c.vulnStatusEs}${c.inKev ? ' · En CISA KEV' : ''}` })
                ]),
                el('div', { className: 'cell-mono', textContent: formatDateEs(c.published) }),
                el('div', { className: 'cell-mono', textContent: typeof c.cvssScore === 'number' ? c.cvssScore.toFixed(1) : '—' }),
                el('div', {}, [el('span', { className: `tag tag-${patchClass}`, textContent: c.patchStatusLabelEs })]),
                el('div', { className: 'row-actions' }, [
                    el('a', {
                        className: 'btn btn-outline btn-sm',
                        href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.cveID)}`,
                        onclick: (e) => e.stopPropagation()
                    }, ['Ficha NVD', svgIcon(['M7 17 17 7', 'M7 7h10v10'], 12)]),
                    chevron
                ])
            ]);

            const refs = (c.referenceUrls || []).map(url => el('li', {}, [el('a', { href: url, textContent: url })]));
            const drawer = el('div', { className: 'dossier-drawer' }, [
                el('div', { className: 'drawer-inner' }, [
                    el('div', { className: 'drawer-content' }, [
                        el('div', {}, [
                            el('p', { className: 'drawer-summary', textContent: c.summaryEs }),
                            c.descriptionOriginal
                                ? el('details', { className: 'original-note' }, [
                                    el('summary', { textContent: 'Ver descripción técnica original (NVD / inglés)' }),
                                    el('p', { textContent: c.descriptionOriginal })
                                ])
                                : null
                        ]),
                        el('div', {}, [
                            el('div', { className: 'micro-label', textContent: 'Referencias públicas' }),
                            refs.length > 0 ? el('ul', { className: 'drawer-recs' }, refs) : el('p', { className: 'hint-text', textContent: 'Sin referencias adicionales.' })
                        ])
                    ])
                ])
            ]);

            item.appendChild(row);
            item.appendChild(drawer);
            list.appendChild(item);
        });
    }

    async function loadIncibeVulns() {
        const searchEl = document.getElementById('incibeVulnSearch');
        const sevEl = document.getElementById('incibeVulnSevSelect');
        const params = new URLSearchParams({
            q: searchEl ? searchEl.value : '',
            severity: sevEl ? sevEl.value : '',
            limit: String(state.incibeVulnLimit),
            offset: String(state.incibeVulnOffset)
        });
        const data = await apiGet(`/api/incibe-vulns?${params.toString()}`);
        state.incibeVulnTotal = data.total;

        document.getElementById('incibeVulnCount').textContent = `${data.items.length} de ${formatNum(data.total)} vulnerabilidades INCIBE-CERT`;
        const page = Math.floor(state.incibeVulnOffset / state.incibeVulnLimit) + 1;
        const totalPages = Math.max(1, Math.ceil(data.total / state.incibeVulnLimit));
        document.getElementById('incibeVulnPageInfo').textContent = `Página ${page} / ${totalPages}`;
        document.getElementById('incibeVulnPrevBtn').disabled = state.incibeVulnOffset <= 0;
        document.getElementById('incibeVulnNextBtn').disabled = state.incibeVulnOffset + state.incibeVulnLimit >= data.total;

        const list = document.getElementById('incibeVulnList');
        list.textContent = '';

        if (!data.items || data.items.length === 0) {
            list.appendChild(el('div', { style: 'padding:20px;', className: 'hint-text', textContent: 'No se encontraron vulnerabilidades de INCIBE-CERT para este filtro.' }));
            return;
        }

        const statusMapEs = {
            CRITICAL: 'Gravedad crítica (CVSS 2.0)',
            HIGH: 'Gravedad alta (CVSS 2.0)',
            MEDIUM: 'Gravedad moderada (CVSS 2.0)',
            MODERATE: 'Gravedad moderada (CVSS 2.0)',
            LOW: 'Gravedad leve (CVSS 2.0)'
        };

        data.items.forEach(v => {
            const isOpen = state.openIncibeVulnId === v.cveID;
            const sevClass = v.severity === 'UNKNOWN' ? 'MODERATE' : (v.severity || 'MODERATE');
            const rawStatus = String(v.incibeStatusEs || '').trim();
            const localizedStatus = statusMapEs[rawStatus.toUpperCase()] || rawStatus || 'INCIBE-CERT España';
            const item = el('article', { className: `dossier-item ${isOpen ? 'open' : ''}` });
            const chevron = svgIcon(['m6 9 6 6 6-6'], 16);
            chevron.classList.add('chevron');

            const row = el('div', {
                className: 'dossier-row cve-row',
                role: 'button',
                tabindex: '0',
                'aria-expanded': String(isOpen),
                onclick: () => {
                    const willOpen = !item.classList.contains('open');
                    document.querySelectorAll('#incibeVulnList .dossier-item.open').forEach(o => {
                        o.classList.remove('open');
                        o.querySelector('.dossier-row')?.setAttribute('aria-expanded', 'false');
                    });
                    if (willOpen) {
                        item.classList.add('open');
                        row.setAttribute('aria-expanded', 'true');
                        state.openIncibeVulnId = v.cveID;
                    } else {
                        state.openIncibeVulnId = null;
                    }
                },
                onkeydown: (e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        row.click();
                    }
                }
            }, [
                el('div', {}, [el('span', { className: `sev-pill sev-${sevClass}` }, [el('span', { className: 'sev-dot' }), v.severityLabel || 'Sin puntuar'])]),
                el('div', {}, [
                    el('div', { className: 'svc-name', style: 'font-family:var(--font-mono);font-size:0.9rem;', textContent: v.cveID }),
                    el('div', { className: 'svc-domain', textContent: `${localizedStatus}${v.inKev ? ' · En CISA KEV' : ''}` })
                ]),
                el('div', { className: 'cell-mono', textContent: formatDateEs(v.publishedDate || v.pubDate) }),
                el('div', { className: 'cell-mono', textContent: typeof v.cvssScore === 'number' ? v.cvssScore.toFixed(1) : '—' }),
                el('div', {}, [el('span', { className: 'tag', textContent: v.cwe || 'Sin CWE' })]),
                el('div', { className: 'row-actions' }, [
                    v.link
                        ? el('a', {
                            className: 'btn btn-outline btn-sm',
                            href: v.link,
                            onclick: (e) => e.stopPropagation()
                        }, ['Ficha INCIBE', svgIcon(['M7 17 17 7', 'M7 7h10v10'], 12)])
                        : null,
                    chevron
                ])
            ]);

            const refs = (v.referenceUrls || []).map(url => el('li', {}, [el('a', { href: url, textContent: url })]));
            const drawer = el('div', { className: 'dossier-drawer' }, [
                el('div', { className: 'drawer-inner' }, [
                    el('div', { className: 'drawer-content' }, [
                        el('div', {}, [
                            el('p', { className: 'drawer-summary', textContent: v.summaryEs }),
                            v.cvssVector
                                ? el('div', {}, [
                                    el('div', { className: 'micro-label', textContent: 'Vector CVSS 3.1' }),
                                    el('code', { className: 'vector-line', textContent: v.cvssVector })
                                ])
                                : null,
                            v.descriptionOriginal
                                ? el('details', { className: 'original-note' }, [
                                    el('summary', { textContent: 'Ver descripción técnica original (inglés)' }),
                                    el('p', { textContent: v.descriptionOriginal })
                                ])
                                : null
                        ]),
                        el('div', {}, [
                            el('div', { className: 'micro-label', textContent: 'Referencias públicas' }),
                            refs.length > 0 ? el('ul', { className: 'drawer-recs' }, refs) : el('p', { className: 'hint-text', textContent: 'Sin referencias adicionales.' })
                        ])
                    ])
                ])
            ]);

            item.appendChild(row);
            item.appendChild(drawer);
            list.appendChild(item);
        });
    }

    async function loadKev() {
        const params = new URLSearchParams({
            q: document.getElementById('kevSearch').value,
            noPatchOnly: document.getElementById('kevNoPatchOnly').checked ? 'true' : '',
            ransomwareOnly: document.getElementById('kevRwOnly').checked ? 'true' : '',
            epssMin: document.getElementById('kevHighEpssOnly').checked ? '0.5' : '',
            limit: String(state.kevLimit),
            offset: String(state.kevOffset)
        });
        const data = await apiGet(`/api/kev?${params.toString()}`);
        state.kevTotal = data.total;

        document.getElementById('kevCount').textContent = `${data.items.length} de ${formatNum(data.total)} vulnerabilidades explotadas`;
        const page = Math.floor(state.kevOffset / state.kevLimit) + 1;
        const totalPages = Math.max(1, Math.ceil(data.total / state.kevLimit));
        document.getElementById('kevPageInfo').textContent = `Página ${page} / ${totalPages}`;
        document.getElementById('kevPrevBtn').disabled = state.kevOffset <= 0;
        document.getElementById('kevNextBtn').disabled = state.kevOffset + state.kevLimit >= data.total;

        const tbody = document.querySelector('#kevTable tbody');
        tbody.textContent = '';

        for (const k of data.items) {
            const epssText = typeof k.epss === 'number' ? `${(k.epss * 100).toFixed(1)}%` : '—';
            const isRw = String(k.knownRansomwareCampaignUse).toLowerCase() === 'known';
            tbody.appendChild(el('tr', {}, [
                el('td', { className: 'cell-mono', textContent: formatDateEs(k.dateAdded) }),
                el('td', {}, [el('a', { href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(k.cveID)}`, textContent: k.cveID })]),
                el('td', { textContent: `${k.vendorProject} / ${k.product}` }),
                el('td', { className: 'cell-mono', textContent: epssText }),
                el('td', {}, [el('span', { className: `tag ${k.requiresMitigationOrNoPatch ? 'tag-HIGH' : 'tag-LOW'}`, textContent: k.patchStatusLabelEs || '—' })]),
                el('td', {}, [el('span', { className: `sev-pill ${isRw ? 'sev-CRITICAL' : 'sev-LOW'}`, textContent: k.ransomwareLabelEs || 'Sin confirmar' })]),
                el('td', { textContent: k.summaryEs || k.vulnerabilityName })
            ]));
        }
    }

    function toggleService(serviceName) {
        const clean = String(serviceName || '').trim();
        if (!clean) return;
        const idx = state.selectedServices.findIndex(s => s.toLowerCase() === clean.toLowerCase());
        if (idx >= 0) state.selectedServices.splice(idx, 1);
        else state.selectedServices.push(clean);

        saveJsonStorage(STORAGE_SERVICES_KEY, state.selectedServices);
        renderServiceSelectors();
        loadBreaches();
    }

    function renderServiceSelectors() {
        const popBox = document.getElementById('popularChips');
        popBox.textContent = '';
        for (const svc of state.popularServices) {
            const active = state.selectedServices.some(s =>
                s.toLowerCase() === svc.name.toLowerCase() || s.toLowerCase() === svc.domain.toLowerCase()
            );
            popBox.appendChild(el('button', {
                className: `chip ${active ? 'active' : ''}`,
                textContent: svc.name,
                onclick: () => toggleService(svc.name)
            }));
        }

        const selBox = document.getElementById('selectedServicesList');
        selBox.textContent = '';
        document.getElementById('selectedCount').textContent = String(state.selectedServices.length);
        for (const s of state.selectedServices) {
            selBox.appendChild(el('button', {
                className: 'chip chip-picked',
                textContent: `${s} ×`,
                onclick: () => toggleService(s)
            }));
        }
    }

    async function generatePlan() {
        const box = document.getElementById('planResults');
        box.textContent = '';
        if (state.selectedServices.length === 0) {
            box.appendChild(el('div', { className: 'surface', textContent: 'Añade al menos un servicio para generar tu plan de acción.' }));
            return;
        }
        const res = await fetch('/api/action-plan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ services: state.selectedServices })
        });
        const plan = await res.json();

        const groups = [
            { title: 'Prioridad inmediata — Cambiar contraseña', count: plan.summary.immediateCount, tier: 'CRITICAL', items: plan.immediate },
            { title: 'Prioridad alta — Reforzar doble factor', count: plan.summary.highCount, tier: 'HIGH', items: plan.high },
            { title: 'Seguimiento — Exposición moderada o leve', count: plan.summary.monitorCount, tier: 'MODERATE', items: plan.monitor }
        ];

        for (const grp of groups) {
            if (grp.items.length === 0) continue;
            const grpEl = el('div', { className: 'surface' }, [
                el('div', { className: 'plan-group-head' }, [
                    el('h3', { className: 'section-heading', textContent: grp.title }),
                    el('span', { className: `sev-pill sev-${grp.tier}`, textContent: `${grp.count} servicio${grp.count === 1 ? '' : 's'}` })
                ])
            ]);

            for (const item of grp.items) {
                const doneKey = `${item.id}:${item.latestBreachDate}`;
                const isDone = Boolean(state.doneItems[doneKey]);
                const checkbox = el('input', { type: 'checkbox', ...(isDone ? { checked: 'checked' } : {}) });
                const card = el('div', { className: `plan-item ${isDone ? 'done' : ''}` });
                checkbox.addEventListener('change', () => {
                    state.doneItems[doneKey] = checkbox.checked;
                    saveJsonStorage(STORAGE_DONE_KEY, state.doneItems);
                    card.classList.toggle('done', checkbox.checked);
                });

                card.appendChild(el('div', { className: 'plan-item-head' }, [
                    el('label', { className: 'plan-check' }, [
                        checkbox,
                        el('span', { className: 'plan-item-title', textContent: `${item.title} · ${formatDateEs(item.latestBreachDate)}` })
                    ]),
                    el('div', { className: 'btn-group' }, [
                        el('span', { className: `sev-pill sev-${item.severity}`, textContent: `${item.severityLabel} (${item.score})` }),
                        item.securityLinks?.passwordUrl
                            ? el('a', { className: 'btn btn-primary btn-sm', href: item.securityLinks.passwordUrl }, [
                                'Ir a cambiar clave',
                                svgIcon(['M7 17 17 7', 'M7 7h10v10'], 12)
                            ])
                            : null
                    ])
                ]));
                card.appendChild(el('div', { className: 'tags', style: 'margin-top:8px;' },
                    (item.exposedData || []).slice(0, 8).map(dc => el('span', { className: `tag tag-${dc.level}`, textContent: dc.es }))
                ));
                card.appendChild(el('ul', { className: 'drawer-recs' }, (item.recommendations || []).map(r => el('li', { textContent: r }))));
                grpEl.appendChild(card);
            }
            box.appendChild(grpEl);
        }

        if ((plan.clean || []).length > 0) {
            box.appendChild(el('div', { className: 'surface' }, [
                el('div', { className: 'plan-group-head' }, [
                    el('h3', { className: 'section-heading', textContent: 'Sin brechas públicas registradas' }),
                    el('span', { className: 'sev-pill sev-LOW', textContent: `${plan.clean.length}` })
                ]),
                el('div', { className: 'tags' }, plan.clean.map(c => el('span', { className: 'tag tag-LOW', textContent: c.service })))
            ]));
        }
    }

    async function sha1HexUpper(input) {
        const enc = new TextEncoder().encode(input);
        const buf = await crypto.subtle.digest('SHA-1', enc);
        return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    }

    async function checkPasswordPrivacySafe() {
        const pw = document.getElementById('pwCheckInput').value;
        const out = document.getElementById('pwCheckResult');
        out.className = 'pw-feedback';
        if (!pw) {
            out.textContent = 'Escribe una contraseña para realizar la comprobación.';
            return;
        }
        out.textContent = 'Calculando hash SHA-1 localmente…';
        try {
            const fullHash = await sha1HexUpper(pw);
            const prefix = fullHash.slice(0, 5);
            const suffix = fullHash.slice(5);
            const res = await fetch(`/api/password-prefix/${prefix}`);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const text = await res.text();
            let matchCount = 0;
            for (const line of text.split(/\r?\n/)) {
                const [lineSuffix, countStr] = line.trim().split(':');
                if (lineSuffix && lineSuffix.toUpperCase() === suffix) {
                    matchCount = parseInt(countStr, 10) || 0;
                    break;
                }
            }
            if (matchCount > 0) {
                out.className = 'pw-feedback is-bad';
                out.textContent = `Filtrada ${formatNum(matchCount)} veces en brechas conocidas. Cámbiala cuanto antes. Solo se envió el prefijo SHA-1 ${prefix}.`;
            } else {
                out.className = 'pw-feedback is-good';
                out.textContent = `No aparece en filtraciones públicas conocidas. Solo se envió el prefijo SHA-1 ${prefix}.`;
            }
        } catch (err) {
            out.textContent = `No se pudo comprobar en este momento: ${err.message}`;
        }
    }

    function debounce(fn, ms) {
        let timer;
        return (...args) => {
            clearTimeout(timer);
            timer = setTimeout(() => fn(...args), ms);
        };
    }

    function bindEvents() {
        document.getElementById('brandLink').addEventListener('click', (e) => {
            e.preventDefault();
            switchView('radar');
        });
        document.querySelectorAll('.nav-tab').forEach(btn => {
            btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
        });
        document.getElementById('themeBtn').addEventListener('click', () => {
            applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
        });
        document.getElementById('printBtn').addEventListener('click', () => window.print());

        document.getElementById('syncBtn').addEventListener('click', async () => {
            const btn = document.getElementById('syncBtn');
            const st = document.getElementById('syncStatus');
            btn.classList.add('syncing');
            btn.disabled = true;
            st.textContent = 'Actualizando fuentes públicas…';
            try {
                await fetch('/api/sync', { method: 'POST' });
                await loadOverview();
                if (state.radarLoaded) await loadRadarData();
                if (state.breachesLoaded) await loadBreaches();
                if (state.cveLoaded) { await loadNvdCves(); await loadIncibeVulns(); await loadKev(); }
                st.textContent = 'Fuentes actualizadas ahora mismo';
            } catch (err) {
                st.textContent = `Error al actualizar: ${err.message}`;
            } finally {
                btn.classList.remove('syncing');
                btn.disabled = false;
            }
        });

        // Brechas
        document.getElementById('breachSearch').addEventListener('input', debounce(e => {
            state.breachQuery = e.target.value;
            state.breachOffset = 0;
            loadBreaches();
        }, 180));
        document.getElementById('breachCountrySelect').addEventListener('change', e => {
            state.breachCountry = e.target.value;
            state.breachOffset = 0;
            loadBreaches();
        });
        document.getElementById('breachPeriodSelect').addEventListener('change', e => {
            state.breachSinceYear = e.target.value;
            state.breachOffset = 0;
            loadBreaches();
        });
        document.querySelectorAll('#severityChips .seg-btn').forEach(chip => {
            chip.addEventListener('click', () => {
                document.querySelectorAll('#severityChips .seg-btn').forEach(c => c.classList.remove('active'));
                chip.classList.add('active');
                state.breachSeverity = chip.getAttribute('data-sev') || '';
                state.breachOffset = 0;
                loadBreaches();
            });
        });
        document.getElementById('mustChangeFilter').addEventListener('change', e => {
            state.breachMustChange = e.target.checked;
            state.breachOffset = 0;
            loadBreaches();
        });
        document.getElementById('prevPageBtn').addEventListener('click', () => {
            state.breachOffset = Math.max(0, state.breachOffset - state.breachLimit);
            loadBreaches();
        });
        document.getElementById('nextPageBtn').addEventListener('click', () => {
            if (state.breachOffset + state.breachLimit < state.breachTotal) {
                state.breachOffset += state.breachLimit;
                loadBreaches();
            }
        });

        // Mi plan
        document.getElementById('addCustomServiceBtn').addEventListener('click', () => {
            const inp = document.getElementById('customServiceInput');
            if (inp.value.trim()) { toggleService(inp.value.trim()); inp.value = ''; }
        });
        document.getElementById('customServiceInput').addEventListener('keydown', e => {
            if (e.key === 'Enter') document.getElementById('addCustomServiceBtn').click();
        });
        document.getElementById('generatePlanBtn').addEventListener('click', generatePlan);
        document.getElementById('clearServicesBtn').addEventListener('click', () => {
            state.selectedServices = [];
            saveJsonStorage(STORAGE_SERVICES_KEY, state.selectedServices);
            renderServiceSelectors();
            generatePlan();
        });
        document.getElementById('pwCheckBtn').addEventListener('click', checkPasswordPrivacySafe);
        document.getElementById('pwCheckInput').addEventListener('keydown', e => {
            if (e.key === 'Enter') checkPasswordPrivacySafe();
        });

        // Ciberataques (tipo + país + mes + paginación)
        document.querySelectorAll('#attackTypeChips .seg-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                document.querySelectorAll('#attackTypeChips .seg-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                state.radarType = btn.getAttribute('data-type') || 'ransomware';
                state.radarOffset = 0;
                loadRadarData();
            });
        });
        document.getElementById('radarCountrySelect').addEventListener('change', e => {
            selectRadarCountry(e.target.value);
        });
        document.getElementById('clearCountryRankBtn').addEventListener('click', () => {
            selectRadarCountry('ALL');
        });
        document.getElementById('radarMonthInput').addEventListener('change', e => {
            state.radarMonth = e.target.value;
            state.radarOffset = 0;
            loadRadarData();
        });
        document.getElementById('clearRadarMonthBtn').addEventListener('click', () => {
            state.radarMonth = '';
            const inp = document.getElementById('radarMonthInput');
            if (inp) inp.value = '';
            state.radarOffset = 0;
            loadRadarData();
        });
        document.getElementById('radarSearch').addEventListener('input', debounce(e => {
            state.radarQuery = e.target.value;
            state.radarOffset = 0;
            loadRadarData();
        }, 180));
        document.getElementById('radarPrevBtn').addEventListener('click', () => {
            state.radarOffset = Math.max(0, state.radarOffset - state.radarLimit);
            loadRadarData();
        });
        document.getElementById('radarNextBtn').addEventListener('click', () => {
            if (state.radarOffset + state.radarLimit < state.radarTotal) {
                state.radarOffset += state.radarLimit;
                loadRadarData();
            }
        });

        // Vulnerabilidades (CVE)
        document.querySelectorAll('#cveSubtabs .subtab').forEach(tab => {
            tab.addEventListener('click', () => {
                activateCveSubtab(tab.getAttribute('data-ctab'));
            });
        });
        document.getElementById('incibeVulnSearch').addEventListener('input', debounce(() => { state.incibeVulnOffset = 0; loadIncibeVulns(); }, 180));
        document.getElementById('incibeVulnSevSelect').addEventListener('change', () => { state.incibeVulnOffset = 0; loadIncibeVulns(); });
        document.getElementById('incibeVulnPrevBtn').addEventListener('click', () => {
            state.incibeVulnOffset = Math.max(0, state.incibeVulnOffset - state.incibeVulnLimit);
            loadIncibeVulns();
        });
        document.getElementById('incibeVulnNextBtn').addEventListener('click', () => {
            if (state.incibeVulnOffset + state.incibeVulnLimit < state.incibeVulnTotal) {
                state.incibeVulnOffset += state.incibeVulnLimit;
                loadIncibeVulns();
            }
        });
        document.getElementById('nvdSearch').addEventListener('input', debounce(() => { state.nvdOffset = 0; loadNvdCves(); }, 180));
        document.getElementById('nvdPatchSelect').addEventListener('change', () => { state.nvdOffset = 0; loadNvdCves(); });
        document.getElementById('nvdSevSelect').addEventListener('change', () => { state.nvdOffset = 0; loadNvdCves(); });
        document.getElementById('nvdExploitOnly').addEventListener('change', () => { state.nvdOffset = 0; loadNvdCves(); });
        document.getElementById('nvdPrevBtn').addEventListener('click', () => {
            state.nvdOffset = Math.max(0, state.nvdOffset - state.nvdLimit);
            loadNvdCves();
        });
        document.getElementById('nvdNextBtn').addEventListener('click', () => {
            if (state.nvdOffset + state.nvdLimit < state.nvdTotal) {
                state.nvdOffset += state.nvdLimit;
                loadNvdCves();
            }
        });

        document.getElementById('kevSearch').addEventListener('input', debounce(() => { state.kevOffset = 0; loadKev(); }, 180));
        document.getElementById('kevNoPatchOnly').addEventListener('change', () => { state.kevOffset = 0; loadKev(); });
        document.getElementById('kevRwOnly').addEventListener('change', () => { state.kevOffset = 0; loadKev(); });
        document.getElementById('kevHighEpssOnly').addEventListener('change', () => { state.kevOffset = 0; loadKev(); });
        document.getElementById('kevPrevBtn').addEventListener('click', () => {
            state.kevOffset = Math.max(0, state.kevOffset - state.kevLimit);
            loadKev();
        });
        document.getElementById('kevNextBtn').addEventListener('click', () => {
            if (state.kevOffset + state.kevLimit < state.kevTotal) {
                state.kevOffset += state.kevLimit;
                loadKev();
            }
        });

        window.addEventListener('resize', debounce(() => {
            updateNavIndicator();
            if (state.overview) drawOverviewCharts(state.overview, state.lastGroups, state.lastSectors, state.lastTrend);
        }, 120));
    }

    async function init() {
        const savedTheme = loadJsonStorage(STORAGE_THEME_KEY, 'light');
        document.documentElement.setAttribute('data-theme', savedTheme === 'dark' ? 'dark' : 'light');
        bindEvents();
        requestAnimationFrame(updateNavIndicator);
        try {
            await loadOverview();
            state.radarLoaded = true;
            await loadRadarData();
            requestAnimationFrame(updateNavIndicator);
        } catch (err) {
            document.getElementById('syncStatus').textContent = `Error: ${err.message}`;
        }
    }

    init();
})();
