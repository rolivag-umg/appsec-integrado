#!/usr/bin/env bash
# Regenera TODAS las evidencias locales reproducibles en ./evidence.
# Requisitos: python 3.11+, `opa` en el PATH (o OPA_BIN), checkov instalable.
# Las herramientas que requieren Docker/red (Trivy, ZAP) se documentan en README.md.
set -uo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON_BIN:-python}"
OPA="${OPA_BIN:-opa}"
CHECKOV="${CHECKOV_BIN:-checkov}"
OUT=evidence
mkdir -p "$OUT"
export SEMGREP_SEND_METRICS=off

step() { printf '\n=== %s ===\n' "$1"; }

step "Pruebas — versión CORREGIDA (esperado: todas pasan)"
$PY -m pytest -v 2>&1 | tee "$OUT/pytest-corregida.txt" | tail -4

step "Pruebas — versión VULNERABLE aislada (esperado: fallan T2 y T6)"
APP_TARGET=vulnerable_lab.main $PY -m pytest -v 2>&1 | tee "$OUT/pytest-vulnerable.txt" | tail -4

step "Semgrep — pruebas de la regla propia"
semgrep --test --metrics=off --disable-version-check semgrep/rules 2>&1 | tee "$OUT/semgrep-test.txt" | tail -2

step "Semgrep — escaneo de la versión corregida"
semgrep scan --metrics=off --disable-version-check --config semgrep/rules --json -o "$OUT/semgrep-corregida.json" app/ >/dev/null 2>&1
$PY - <<'EOF'
import json; d=json.load(open("evidence/semgrep-corregida.json")); print("hallazgos:", len(d["results"]))
EOF

step "Semgrep — escaneo de la versión vulnerable"
semgrep scan --metrics=off --disable-version-check --config semgrep/rules --json -o "$OUT/semgrep-vulnerable.json" vulnerable_lab/ >/dev/null 2>&1
$PY - <<'EOF'
import json; d=json.load(open("evidence/semgrep-vulnerable.json"))
for r in d["results"]: print(r["check_id"].split(".",2)[-1], "línea", r["start"]["line"])
EOF

step "SCA — pip-audit (incluye dependencias transitivas)"
pip-audit -r requirements.txt -f json -o "$OUT/pip-audit.json" 2>&1 | tail -2

step "SBOM CycloneDX (entorno con solo dependencias de ejecución)"
RT="$(mktemp -d)"; $PY -m venv "$RT" && "$RT/bin/pip" install -q -r requirements.txt
cyclonedx-py environment "$RT" --of JSON -o "$OUT/sbom.cdx.json" && echo "SBOM generado"

step "OPA — pruebas de la política y puerta"
$OPA test policy/ -v 2>&1 | tee "$OUT/opa-test.txt" | tail -3
{ scripts/opa_gate.sh infra/insecure; echo "exit=$?"; scripts/opa_gate.sh infra/secure; echo "exit=$?"; } 2>&1 | tee "$OUT/opa-gate.txt"

step "Checkov — antes (insecure) y después (secure)"
$CHECKOV -d infra/insecure --framework terraform --compact -o cli > "$OUT/checkov-insecure.txt" 2>&1; grep -E "Passed checks" "$OUT/checkov-insecure.txt"
$CHECKOV -d infra/secure   --framework terraform --compact -o cli > "$OUT/checkov-secure.txt"   2>&1; grep -E "Passed checks" "$OUT/checkov-secure.txt"
