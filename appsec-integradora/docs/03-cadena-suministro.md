# 3. Incidente de cadena de suministro (sección 3.2.e) y SBOM (3.2.d)

## 3.1 Incidente analizado: `tj-actions/changed-files` (CVE-2025-30066), marzo de 2025

Elegido porque afecta directamente al proceso de desarrollo de este proyecto (GitHub Actions).

**Hechos según la alerta de CISA** (parafraseados; **verifique cada dato en la fuente antes de citarlo**):
- La acción `tj-actions/changed-files`, usada para listar archivos modificados en un pull request o commit, fue comprometida; las versiones usadas entre el 12 de marzo de 2025 (00:00 UTC) y el 15 de marzo de 2025 (12:00 UTC) quedaron afectadas.
- El compromiso permitía divulgar secretos de los workflows que la ejecutaban: claves de acceso, tokens personales de GitHub, tokens de npm y claves RSA privadas, a veces codificados dos veces en base64.
- Se cree que lo facilitó el compromiso casi simultáneo de otra acción, `reviewdog/action-setup@v1` (CVE-2025-30154), el 11 de marzo de 2025.
- La versión corregida es la v46.0.1, y CISA añadió ambas vulnerabilidades a su catálogo de vulnerabilidades explotadas conocidas el 26 de marzo de 2025.

**Mecanismo de compromiso (qué debe profundizar usted):** la alerta de CISA no detalla qué código se modificó. Complete esta sección con el análisis técnico de al menos una fuente adicional (ver abajo), en especial cómo el atacante logró que workflows que referenciaban etiquetas de versión ejecutaran código malicioso, y cómo se filtraron los secretos.

**Fuentes para verificar y ampliar:**
- CISA, alerta del 18/03/2025: https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066
- Aviso de GitHub: GHSA-mrrh-fwg8-r2c3
- Análisis técnicos: Sysdig, Aqua Security, Unit 42 (resultados de búsqueda del 2026-11-21; abra y lea cada uno).

## 3.2 Dos controles aplicables a ESTE proceso de desarrollo

| # | Control | Cómo se aplica aquí | Estado |
|---|---|---|---|
| C-1 | **Fijar las acciones de terceros por SHA de commit completo** (no por etiqueta `@v4`) y revisar actualizaciones con Dependabot | En `security.yml`, sustituir `uses: actions/checkout@v4` por `actions/checkout@<sha40>  # v4.x.y` | **Pendiente**: yo no pude resolver los SHA reales desde este entorno; hágalo con `gh api repos/actions/checkout/commits/v4 --jq .sha` o con la herramienta `pinact` |
| C-2 | **Mínimo privilegio y aislamiento de secretos en CI** | Ya aplicado: `permissions: contents: read` a nivel de workflow; ningún job usa secretos; el único secreto de la app (`APP_JWT_SECRET`) se genera efímero en el job DAST | Aplicado |

Control complementario ya implementado en el repositorio: `requirements.txt` con versiones exactas + `pip-audit` bloqueante + SBOM (abajo).

## 3.3 SBOM CycloneDX (`evidence/sbom.cdx.json`)

Generado con `cyclonedx-py environment` sobre un entorno que contiene **solo** las dependencias de ejecución: formato CycloneDX 1.6 JSON, 16 componentes (directos y transitivos), 16 relaciones de dependencia. Entre ellos `PyJWT`, `fastapi`, `starlette`, `pydantic`, `pydantic_core`, `uvicorn`, `anyio`, `h11`, `click`. (El inventario incluye también `pip`, presente en el entorno; menciónelo si lo señala el evaluador.)

**Cómo se usaría ante una alerta posterior** (ejemplo: se publica un CVE en `starlette 1.10.0`):
1. Buscar el componente por su `purl` en el SBOM: `jq '.components[] | select(.name=="starlette")' evidence/sbom.cdx.json`.
2. Revisar `dependencies[]` para ver qué componentes dependen de él (alcance transitivo).
3. Confirmar la versión exacta desplegada con la del SBOM de esa liberación, abrir un ticket y re-ejecutar `pip-audit` tras actualizar el pin.
4. Conservar un SBOM por cada artefacto liberado (el pipeline lo publica como artefacto) para responder sin tener que reconstruir entornos.

## 3.4 SCA (`evidence/pip-audit.json`)

`pip-audit -r requirements.txt` resolvió y auditó 15 dependencias (directas y transitivas) el 2026-11-21: **0 vulnerabilidades conocidas**. Se documenta tal cual: no se añadió ninguna dependencia vulnerable para generar alertas, como exige el enunciado. Alternativas de tratamiento si apareciera una: actualizar el pin, sustituir el paquete, aplicar una mitigación documentada con fecha de revisión, o aceptar el riesgo con aprobación formal.
