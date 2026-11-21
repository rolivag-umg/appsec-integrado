#!/usr/bin/env bash
# Demostración de bloqueo: solo usar en la rama demo, nunca desplegar.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(git -C "$PROJECT_ROOT" rev-parse --show-toplevel)"
PROJECT_PREFIX="$(git -C "$PROJECT_ROOT" rev-parse --show-prefix)"
APP_PATH="${PROJECT_PREFIX}app/main.py"
BRANCH="demo/vulnerable-bloqueo"
git -C "$REPO_ROOT" switch -c "$BRANCH"
cp "$PROJECT_ROOT/vulnerable_lab/main.py" "$PROJECT_ROOT/app/main.py"
git -C "$REPO_ROOT" add -- "$APP_PATH"
git -C "$REPO_ROOT" commit -m "demo: reintroduce BOLA y SQLi para demostrar el bloqueo del pipeline (NO fusionar)"
echo
echo "Commit de demostración: $(git -C "$REPO_ROOT" rev-parse HEAD)"
echo "Ahora ejecute: git -C \"$REPO_ROOT\" push -u origin $BRANCH"
echo "Espere el fallo de tests-security y sast y guarde la URL de la corrida."
