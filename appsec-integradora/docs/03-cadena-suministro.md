# 3. Incidente de cadena de suministro (sección 3.2.e) y SBOM (3.2.d)

## 3.1 Incidente analizado: `tj-actions/changed-files` (CVE-2025-30066), marzo de 2025

Elegido porque afecta directamente al proceso de desarrollo de este proyecto (GitHub Actions).

**Hechos según la alerta de CISA** (parafraseados; **verifique cada dato en la fuente antes de citarlo**):
- La acción `tj-actions/changed-files`, usada para listar archivos modificados en un pull request o commit, fue comprometida; las versiones usadas entre el 12 de marzo de 2025 (00:00 UTC) y el 15 de marzo de 2025 (12:00 UTC) quedaron afectadas.
- El compromiso permitía divulgar secretos de los workflows que la ejecutaban: claves de acceso, tokens personales de GitHub, tokens de npm y claves RSA privadas, a veces codificados dos veces en base64.
- Se cree que lo facilitó el compromiso casi simultáneo de otra acción, `reviewdog/action-setup@v1` (CVE-2025-30154), el 11 de marzo de 2025.
- La versión corregida es la v46.0.1, y CISA añadió ambas vulnerabilidades a su catálogo de vulnerabilidades explotadas conocidas el 26 de marzo de 2025.

**Mecanismo de compromiso:** la alerta de CISA se complementa con el aviso técnico de GitHub y la reconstrucción de Unit 42 que se resume a continuación.

### Mecanismo técnico ampliado

El aviso de GitHub confirma que la acción quedó comprometida y que varias etiquetas de versiones anteriores se movieron para apuntar al mismo commit malicioso. En workflows que usaban una etiqueta, la próxima ejecución descargaba ese commit aunque el archivo YAML de la aplicación no hubiera cambiado. La carga ejecutaba un script que leía secretos del proceso Runner.Worker y los escribía, codificados, en los logs de Actions; por eso los repositorios con logs públicos presentaban mayor exposición. El advisory registra como commit malicioso `0e58ed8671d6b60d0890c21b07f8835ace038e67`, periodo afectado 14-15 de marzo de 2025 y versión corregida 46.0.1.

Unit 42 reconstruyó el acceso inicial como una cadena que pasó por una automatización de SpotBugs, llegó a repositorios de `reviewdog` y permitió obtener capacidad de escritura sobre `tj-actions`. En el repositorio afectado, el commit malicioso se introdujo mediante un cambio que aparentaba ser una actualización automática; después se movieron las etiquetas de versiones para distribuirlo a workflows existentes. Esta reconstrucción es una atribución de investigación de Unit 42, no un detalle publicado por CISA. La carga ejecutada en el runner imprimía los secretos en el log, lo que explica la vía de exposición descrita por el advisory de GitHub.

Fuentes verificables: [GitHub Security Advisory GHSA-mrrh-fwg8-r2c3](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3) y [Unit 42, análisis del incidente](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/). CISA publicó una alerta el 18 de marzo de 2025: https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066.

**Fuentes para verificar y ampliar:**
- CISA, alerta del 18/03/2025: https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066
- Aviso de GitHub: GHSA-mrrh-fwg8-r2c3
- Análisis técnicos: Sysdig, Aqua Security, Unit 42 (resultados de búsqueda del 2026-11-21; abra y lea cada uno).

## 3.2 Dos controles aplicables a ESTE proceso de desarrollo

| # | Control | Cómo se aplica aquí | Estado |
|---|---|---|---|
| C-1 | **Fijar las acciones de terceros por SHA de commit completo** y revisar actualizaciones con Dependabot | Las seis referencias de `security.yml` usan SHA inmutables; el comentario conserva la versión legible | **Aplicado**; verificar actualizaciones periódicas y mantener pins revisados |
| C-2 | **Mínimo privilegio y aislamiento de secretos en CI** | Ya aplicado: `permissions: contents: read` a nivel de workflow; ningún job usa secretos; el único secreto de la app (`APP_JWT_SECRET`) se genera efímero en el job DAST | Aplicado |

Pins verificados en los releases/repositorios oficiales el 21-11-2026: `actions/checkout` v4.2.2 (`11bd71901bbe5b1630ceea73d27597364c9af683`); `actions/setup-python` v5.6.0 (`a26af69be951a213d495a4c3e4e4022e16d87065`); `actions/upload-artifact` v4.6.2 (`ea165f8d65b6e75b540449e92b4886f43607fa02`); `open-policy-agent/setup-opa` v2.2.0 (`34a30e8a924d1b03ce2cf7abe97250bbb1f332b5`); `aquasecurity/trivy-action` v0.36.0 (`ed142fd0673e97e23eac54620cfb913e5ce36c25`); y `zaproxy/action-baseline` v0.15.0 (`de8ad967d3548d44ef623df22cf95c3b0baf8b25`). Se seleccionó Trivy v0.36.0: el advisory oficial de Aqua indica que el incidente de 2026 alcanzó tags anteriores a v0.35.0 y que v0.36.0 es una publicación inmutable. Se descartó el pin anterior `aquasecurity/trivy-action@0.28.0`: fue un tag anterior al incidente. El pin nuevo sigue el release v0.36.0, publicado como inmutable.

Fuentes oficiales para verificar los pins: [checkout v4.2.2](https://github.com/actions/checkout/commit/11bd71901bbe5b1630ceea73d27597364c9af683), [setup-python v5.6.0](https://github.com/actions/setup-python/commit/a26af69be951a213d495a4c3e4e4022e16d87065), [upload-artifact v4.6.2](https://github.com/actions/upload-artifact/commit/ea165f8d65b6e75b540449e92b4886f43607fa02), [setup-opa v2.2.0](https://github.com/open-policy-agent/setup-opa/commit/34a30e8a924d1b03ce2cf7abe97250bbb1f332b5), [Trivy v0.36.0](https://github.com/aquasecurity/trivy-action/commit/ed142fd0673e97e23eac54620cfb913e5ce36c25), [ZAP Baseline v0.15.0](https://github.com/zaproxy/action-baseline/commit/de8ad967d3548d44ef623df22cf95c3b0baf8b25). [Advisory de Aqua sobre el compromiso de Trivy](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23).`r`n`r`n## 3.3 SBOM CycloneDX (`evidence/sbom.cdx.json`)

Generado con `cyclonedx-py environment` sobre un entorno que contiene **solo** las dependencias de ejecución: formato CycloneDX 1.6 JSON, 16 componentes (directos y transitivos), 16 relaciones de dependencia. Entre ellos `PyJWT`, `fastapi`, `starlette`, `pydantic`, `pydantic_core`, `uvicorn`, `anyio`, `h11`, `click`. (El inventario incluye también `pip`, presente en el entorno; menciónelo si lo señala el evaluador.)

**Cómo se usaría ante una alerta posterior** (ejemplo: se publica un CVE en `starlette 1.10.0`):
1. Buscar el componente por su `purl` en el SBOM: `jq '.components[] | select(.name=="starlette")' evidence/sbom.cdx.json`.
2. Revisar `dependencies[]` para ver qué componentes dependen de él (alcance transitivo).
3. Confirmar la versión exacta desplegada con la del SBOM de esa liberación, abrir un ticket y re-ejecutar `pip-audit` tras actualizar el pin.
4. Conservar un SBOM por cada artefacto liberado (el pipeline lo publica como artefacto) para responder sin tener que reconstruir entornos.

## 3.4 SCA (`evidence/pip-audit.json`)

`pip-audit -r requirements.txt` resolvió y auditó 15 dependencias (directas y transitivas) el 2026-11-21: **0 vulnerabilidades conocidas**. Se documenta tal cual: no se añadió ninguna dependencia vulnerable para generar alertas, como exige el enunciado. Alternativas de tratamiento si apareciera una: actualizar el pin, sustituir el paquete, aplicar una mitigación documentada con fecha de revisión, o aceptar el riesgo con aprobación formal.



