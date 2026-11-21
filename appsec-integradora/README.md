# Actividad Integradora — Auditoría, remediación y automatización de controles (API REST)

Maestría en Seguridad Informática · Universidad Mariano Gálvez de Guatemala · Seguridad en Aplicaciones

> **Alcance y ética:** todo corre en un equipo local, con cuentas y datos ficticios. La variante vulnerable (`vulnerable_lab/`) está aislada, se identifica en su cabecera y **no debe exponerse a Internet** ni copiarse a la implementación entregada (salvo en la rama de demostración descrita abajo).

## Estructura

| Ruta | Contenido |
|---|---|
| `app/` | API **corregida** (implementación a liberar) |
| `vulnerable_lab/` | Variante **vulnerable** aislada (D1 BOLA, D2 SQLi, secreto embebido) |
| `tests/` | 8 pruebas de seguridad; `APP_TARGET` elige la variante |
| `semgrep/rules/` | Reglas propias de Semgrep + casos que incumplen/cumplen |
| `policy/` | Política Rego (OPA) y sus pruebas |
| `infra/insecure`, `infra/secure` | Terraform inseguro y corregido (solo análisis estático) |
| `Dockerfile` | Imagen mínima, usuario sin privilegios |
| `.github/workflows/security.yml` | Pipeline con puertas de bloqueo (`BLOCK`) y advertencias (`WARN`) |
| `scripts/` | Evidencias locales, puerta OPA, conversión TF→JSON, demostración de bloqueo |
| `evidence/` | Salidas generadas (pytest, Semgrep, pip-audit, SBOM, OPA, Checkov) |
| `docs/` | Material para el informe (ver `docs/05`) |

## Instalación

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
# OPA (binario único): https://www.openpolicyagent.org/docs/latest/#running-opa  → ponerlo en el PATH
```
Checkov puede entrar en conflicto con `cyclonedx-bom` en un mismo entorno; si ocurre, instálelo en un entorno aparte y use `CHECKOV_BIN`.

## Ejecución y reproducción de los controles

```bash
# Pruebas: corregida (todas pasan) y vulnerable (fallan t2 y t6)
pytest -v
APP_TARGET=vulnerable_lab.main pytest -v

# SAST: pruebas de la regla propia y escaneos
semgrep --test --metrics=off semgrep/rules
semgrep scan --metrics=off --config semgrep/rules app/               # 0 hallazgos
semgrep scan --metrics=off --config semgrep/rules vulnerable_lab/    # 2 reglas, 4 ubicaciones

# SCA y SBOM
pip-audit -r requirements.txt
python -m venv /tmp/rt && /tmp/rt/bin/pip install -r requirements.txt && cyclonedx-py environment /tmp/rt --of JSON -o evidence/sbom.cdx.json

# OPA + IaC
opa test policy/ -v
scripts/opa_gate.sh infra/insecure ; echo $?    # 1 = bloquea
scripts/opa_gate.sh infra/secure   ; echo $?    # 0 = permite
checkov -d infra/insecure --framework terraform --compact
checkov -d infra/secure   --framework terraform --compact

# Todo lo anterior, con salidas guardadas en evidence/
scripts/run_local_evidence.sh

# Ejecutar la API corregida localmente
APP_JWT_SECRET="$(openssl rand -hex 32)" uvicorn app.main:app --host 127.0.0.1 --port 8000
# Documentación interactiva: http://127.0.0.1:8000/docs
```
Cuentas ficticias: `alice / alice-pass-lab`, `bob / bob-pass-lab` (rol user); `admin / admin-pass-lab` (rol admin).

## Qué falta por ejecutar en su entorno

Trivy, ZAP Baseline y las dos corridas de CI vinculadas a commits requieren Docker/GitHub: instrucciones exactas en `docs/05-guia-evidencias-y-informe.md`. Hasta entonces, la decisión de liberación documentada es **CONDICIONAR** (`docs/04`).
