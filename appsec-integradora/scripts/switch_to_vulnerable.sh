#!/usr/bin/env bash
# DEMOSTRACIÓN DEL BLOQUEO DEL PIPELINE (ejecución 1 de 2).
# Sustituye app/main.py por la variante vulnerable AISLADA, en una rama de demostración.
# Nunca ejecutar en la rama principal ni desplegar el resultado.
set -euo pipefail

BRANCH="demo/vulnerable-bloqueo"
git checkout -b "$BRANCH"
cp vulnerable_lab/main.py app/main.py
git add app/main.py
git commit -m "demo: reintroduce BOLA y SQLi para demostrar el bloqueo del pipeline (NO fusionar)"
echo
echo "Ahora ejecute:  git push -u origin $BRANCH"
echo "Espere a que GitHub Actions falle (tests-security y sast) y capture la ejecución."
echo "Anote el hash del commit:  git rev-parse HEAD"
