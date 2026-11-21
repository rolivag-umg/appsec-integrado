#!/usr/bin/env bash
# Restaura la implementación segura en la rama de demostración.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(git -C "$PROJECT_ROOT" rev-parse --show-toplevel)"
PROJECT_PREFIX="$(git -C "$PROJECT_ROOT" rev-parse --show-prefix)"
APP_PATH="${PROJECT_PREFIX}app/main.py"
git -C "$REPO_ROOT" checkout main -- "$APP_PATH"
git -C "$REPO_ROOT" add -- "$APP_PATH"
git -C "$REPO_ROOT" commit -m "fix: restaura autorización por objeto (V8.2.2) y consulta parametrizada (V1.2.4)"
echo
echo "Commit corregido: $(git -C "$REPO_ROOT" rev-parse HEAD)"
echo "Ahora ejecute: git -C \"$REPO_ROOT\" push"
echo "Guarde la URL de la corrida aprobada."
