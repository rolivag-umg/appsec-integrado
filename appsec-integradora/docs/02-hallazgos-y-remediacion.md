# 2. Hallazgos confirmados, remediación y retest (secciones 3.2 y 3.4)

## 2.1 Resultados de herramientas frente a riesgos confirmados

El enunciado exige distinguir lo que **emite una herramienta** de lo **confirmado por revisión técnica**. Valores medidos en las ejecuciones locales (`evidence/`):

| Fuente | Resultado real | ¿Confirmado? | Cómo se confirmó |
|---|---|---|---|
| Semgrep sobre `vulnerable_lab/` | `sql-execute-with-dynamic-string` (línea 106) | **Sí → D2** | Prueba `test_t6` falla en la variante vulnerable |
| Semgrep sobre `vulnerable_lab/` | `jwt-hardcoded-secret` (líneas 23, 66, 83) | Sí (revisión de código) | El secreto `"secret123"` está literal; es una sola causa raíz reportada 3 veces |
| Semgrep sobre `app/` (entregada) | 0 hallazgos | n/a | Resultado real; no se forzaron alertas |
| pip-audit sobre `requirements.txt` | "No known vulnerabilities found" | n/a | Resultado real a la fecha de ejecución (2026-11-21); `evidence/pip-audit.json` |
| Pruebas sobre `vulnerable_lab/` | Fallan `test_t2` y `test_t6` | **Sí → D1 y D2** | Reproducción manual abajo |

> Semgrep no detecta D1 (BOLA): es un defecto de lógica de autorización y no un patrón sintáctico. Lo confirma la prueba dinámica. Esta limitación del SAST es un buen punto para su informe.

## 2.2 D1 — BOLA / IDOR en `GET /documents/{id}` (OWASP API1:2023, CWE-639, ASVS V8.2.2)

| Campo | Contenido |
|---|---|
| Recurso afectado | `GET /documents/{doc_id}` |
| Condiciones de reproducción | Variante `vulnerable_lab`; token válido de alice; documento 2 pertenece a bob |
| Respuesta observada (antes) | `200` con `{"id":2,"owner_id":2,"title":"Informe de Bob","content":"contenido privado de bob"}` |
| Causa raíz | La consulta busca por `id` y devuelve la fila sin comparar `owner_id` con el sujeto autenticado |
| Impacto | Cualquier usuario autenticado lee cualquier documento enumerando ids; confidencialidad rota |
| Cambio aplicado | `app/main.py`: tras el `SELECT`, se devuelve `403` si `owner_id != user.id` y el rol no es `admin` |
| Retest (después) | `test_t2` → 403 sin datos de bob; `test_t1` (positivo) → 200 en recurso propio |

Reproducción manual (solo laboratorio local):
```bash
# 1) Levantar la variante vulnerable AISLADA (solo localhost)
APP_TARGET=vulnerable_lab.main uvicorn vulnerable_lab.main:app --host 127.0.0.1 --port 8001
# 2) Token de alice
TOKEN=$(curl -s -X POST localhost:8001/auth/login -H 'content-type: application/json' \
  -d '{"username":"alice","password":"alice-pass-lab"}' | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
# 3) Leer el documento de bob
curl -s -H "Authorization: Bearer $TOKEN" localhost:8001/documents/2
```

## 2.3 D2 — Inyección SQL en `GET /documents/search` (CWE-89, ASVS V1.2.4)

| Campo | Contenido |
|---|---|
| Recurso afectado | `GET /documents/search?q=` |
| Condiciones de reproducción | Variante `vulnerable_lab`; token de alice; `q = zzz%' OR '1'='1' -- ` |
| Respuesta observada (antes) | Lista que incluye `"Informe de Bob"`: la condición `OR '1'='1'` anula el filtro `owner_id` |
| Causa raíz | La consulta se arma con f-string e interpola `q` (entrada del cliente) directamente en el SQL |
| Impacto | Lectura de filas ajenas; con otras sentencias, lectura de la tabla `users` (hashes) |
| Cambio aplicado | `db.execute("... WHERE owner_id = ? AND title LIKE ?", (uid, f"%{q}%"))` + `Query(min_length=1, max_length=50)` |
| Retest (después) | `test_t6` → ningún dato de bob; `test_t7` (positivo/regresión) → búsqueda legítima devuelve solo el doc de alice |

## 2.4 Comparación antes/después (reproducible)

```bash
APP_TARGET=vulnerable_lab.main pytest -v   # ANTES: 2 failed (t2, t6), 6 passed
pytest -v                                   # DESPUÉS: 8 passed
diff -u vulnerable_lab/main.py app/main.py  # diferencias de código
```

Ambas variantes usan **exactamente las mismas pruebas**. La corrección no desactiva controles ni retira funcionalidad: el endpoint de búsqueda y la lectura de documentos propios siguen funcionando (pruebas positivas `t1` y `t7`).

## 2.5 Hallazgo adicional (de herramienta, confirmado por revisión): secreto JWT embebido

Presente solo en la variante vulnerable. En `app/security.py` el secreto se lee de `APP_JWT_SECRET` y, si falta, se genera aleatoriamente al arrancar (fallo seguro). Verificación: Semgrep 0 hallazgos en `app/` y Semgrep ≥1 en `vulnerable_lab/`.
