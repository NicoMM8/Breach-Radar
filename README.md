# Vigía v2.0 — Observatorio de Brechas y Ciberataques

Plataforma local **100 % en español** y **sin dependencias externas** (Node.js ≥ 20 nativo) que agrupa ciberataques recientes, vulnerabilidades CVE y filtraciones públicas de datos a partir de **8 fuentes abiertas y verificables**.

## Qué incluye

1. **Ciberataques recientes (portada por defecto)**
   - **Ranking interactivo de países más atacados** (con código ISO-2, volumen y porcentaje sobre el total geolocalizado). Al hacer clic en un país se filtra al instante la tabla, las gráficas y el histórico.
   - **Vectores de amenaza activos** con salto directo al filtro o pestaña correspondiente (*Ransomware y extorsión*, *Web y phishing activo*, *Red y botnets / C2*, *Vulnerabilidades recientes NVD + INCIBE* y *Avisos de alerta temprana España*).
   - **Evolución diaria de los últimos 30 días** (barras diarias, línea de tendencia y día pico) + gráficos de **Sectores más afectados** y **Grupos de ransomware más activos**.
   - **Filtros combinables** por tipo de ataque (`Ransomware`, `Todos los tipos`, `Phishing activo`, `Botnets / C2`, `Avisos INCIBE`), país y mes (tanto global como dentro de un país concreto).
   - **Resúmenes en español** generados a partir de metadatos verificados; las notas originales de cada fuente quedan plegadas en `<details>` bajo demanda.
   - Las URLs de phishing se muestran siempre **desarmadas** (`hxxps://` y `[.]`).

2. **Vulnerabilidades (CVE)**
   - **Recién descubiertas (NVD últimos 7 días):** puntuación CVSS, estado de análisis y distinción transparente entre *Sin parche confirmado*, *En análisis sin parche* y *Parche disponible*, además del cruce con CISA KEV.
   - **INCIBE-CERT España:** feed RSS oficial de las 10 vulnerabilidades más recientes catalogadas en España (`https://www.incibe.es/feed/vulnerabilities`) con CVSS 3.1, vector, tipo CWE, referencias seguras y enlace directo a la ficha oficial de `incibe.es`.
   - **Explotadas activamente (CISA KEV — completo):** catálogo federal completo con probabilidad **FIRST EPSS** a 30 días y filtros por ransomware y *solo mitigación / sin parche definitivo*.

3. **Brechas (Have I Been Pwned)**
   - Filtrado por defecto a **Recientes (2025–2026)** con selector para ampliar a *Solo 2026*, *Últimos 3 años* o *Histórico completo (desde 2007)*.
   - **Inferencia de país mejorada:** combina ccTLD, sedes conocidas de dominios `.com/.net/.org` y análisis del sujeto de la descripción oficial de HIBP (evitando atribuir incidentes al país del atacante).
   - **Puente contextual por país:** al seleccionar un país (por ejemplo, España), muestra en vivo los incidentes recientes de ransomware registrados en ese país y un botón directo a `Ciberataques`.
   - Las 166 categorías `DataClasses` de HIBP están traducidas al español y clasificadas en 4 niveles de gravedad (`Crítica`, `Alta`, `Moderada`, `Leve`).

4. **Mi plan y comprobador privado de contraseñas**
   - Prioriza qué servicios requieren cambiar contraseña según el historial completo de HIBP y enlaza a las páginas de seguridad oficiales.
   - Comprobador **k-Anonymity SHA-1**: el hash se calcula en el propio navegador y solo se envían los 5 primeros caracteres hexadecimales a `/api/password-prefix/:prefix`.

5. **Informes y exportación**
   - Paquete **STIX 2.1 (JSON)** correlacionando grupos, organizaciones afectadas, CVEs y brechas.
   - Exportaciones **CSV** compatibles con Excel en español (BOM UTF-8 + protección contra *formula injection*): brechas, ransomware (global o España), CISA KEV + EPSS, NVD recientes, INCIBE-CERT España y OpenPhish desarmado.

## Fuentes públicas integradas

| Fuente | Uso | Endpoint / Feed |
| --- | --- | --- |
| **Ransomware.live** | Incidentes de ransomware por mes y país | `api.ransomware.live/v2` |
| **OpenPhish** | URLs activas de phishing (desarmadas) | `openphish.com/feed.txt` |
| **Feodo Tracker** | Botnets y servidores C2 activos | `feodotracker.abuse.ch/downloads/ipblocklist.json` |
| **NVD API v2.0** | CVEs recién publicadas (paginación al final del rango) | `services.nvd.nist.gov/rest/json/cves/2.0` |
| **INCIBE-CERT (CVEs)** | Últimas vulnerabilidades catalogadas en España | `www.incibe.es/feed/vulnerabilities` |
| **INCIBE-CERT (Avisos)** | Alertas tempranas oficiales en España | `www.incibe.es/incibe-cert/alerta-temprana/avisos/feed` |
| **CISA KEV + FIRST EPSS** | Vulnerabilidades explotadas activamente + probabilidad | `cisa.gov` / `api.first.org` |
| **Have I Been Pwned** | Catálogo de brechas verificadas y Pwned Passwords (k-Anonymity) | `haveibeenpwned.com/api/v3/breaches` |

## Privacidad y seguridad

- **Nunca** descarga ni almacena datos personales filtrados: únicamente metadatos públicos.
- El servidor local escucha exclusivamente en `127.0.0.1:3456` con cabeceras de seguridad (`CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).
- La caché local (`data/cache/`) está excluida de Git en `.gitignore`.

## Inicio rápido

```bash
# 1. Sincronizar las 8 fuentes públicas en data/cache/
npm run sync

# 2. Arrancar el servidor local
npm start
# -> http://127.0.0.1:3456
```

## Endpoints REST principales

- `GET /api/health` — Estado del servicio
- `GET /api/overview` — KPIs, ranking de países, vectores de amenaza y tendencia diaria (30 días)
- `GET /api/ransomware?country=&month=&q=&group=&sector=` — Incidentes de ransomware
- `GET /api/phishing?country=&q=` — Phishing activo desarmado
- `GET /api/botnets?country=&q=` — Botnets y C2 activos
- `GET /api/threats?type=&country=&q=` — Flujo unificado de amenazas
- `GET /api/cves?q=&patchStatus=&severity=&exploitedOnly=` — CVEs recientes (NVD)
- `GET /api/incibe-vulns?q=&severity=` — Vulnerabilidades INCIBE-CERT España
- `GET /api/incibe` — Avisos de alerta temprana INCIBE-CERT
- `GET /api/kev?q=&noPatchOnly=&ransomwareOnly=&epssMin=` — Catálogo completo CISA KEV + EPSS
- `GET /api/breaches?q=&severity=&country=&sinceYear=&mustChange=` — Catálogo de brechas HIBP
- `POST /api/action-plan` — Plan priorizado de cambio de contraseñas
- `GET /api/password-prefix/:prefix` — Proxy k-Anonymity SHA-1 (5 hex)
- `POST /api/sync` — Refresca todas las fuentes en caché
- `GET /api/export/stix` y `GET /api/export/csv?dataset=breaches|ransomware|kev|cves|incibe-vulns|phishing`

## Verificación

```bash
npm run lint:syntax
npm test
```

## Licencia

MIT
