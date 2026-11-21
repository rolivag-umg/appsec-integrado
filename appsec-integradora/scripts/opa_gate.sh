#!/usr/bin/env bash
# Puerta de política: convierte una denegación de OPA en un FALLO efectivo del proceso.
# Uso: scripts/opa_gate.sh <directorio-terraform>
# Código de salida: 0 = permitido, 1 = denegado (bloquea el pipeline), 2 = error de ejecución.
set -euo pipefail

DIR="${1:?uso: opa_gate.sh <directorio-terraform>}"
OPA="${OPA_BIN:-opa}"
PY="${PYTHON_BIN:-python}"
INPUT="$(mktemp)"
trap 'rm -f "$INPUT"' EXIT

"$PY" scripts/tf_to_json.py "$DIR" > "$INPUT" || exit 2

DENIALS="$("$OPA" eval --format raw --input "$INPUT" --data policy/terraform.rego 'data.appsec.terraform.deny' || exit 2)"

if [ "$DENIALS" != "[]" ] && [ -n "$DENIALS" ]; then
  echo "BLOQUEO (OPA): configuración denegada en $DIR"
  echo "$DENIALS"
  exit 1
fi
echo "OPA: configuración permitida en $DIR"
