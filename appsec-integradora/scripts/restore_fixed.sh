#!/usr/bin/env bash
# DEMOSTRACIÓN DEL BLOQUEO DEL PIPELINE (ejecución 2 de 2).
# Restaura la implementación corregida sobre la rama de demostración y crea el commit "de corrección".
set -euo pipefail

git checkout main -- app/main.py
git add app/main.py
git commit -m "fix: restaura autorización por objeto (V8.2.2) y consulta parametrizada (V1.2.4)"
echo
echo "Ahora ejecute:  git push"
echo "Capture la ejecución en verde y anote el hash:  git rev-parse HEAD"
