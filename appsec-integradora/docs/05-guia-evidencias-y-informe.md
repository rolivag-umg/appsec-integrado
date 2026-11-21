# 5. Guía de evidencias y estructura del informe (15 a 20 páginas)

## 5.1 Lo que usted debe ejecutar (no pude hacerlo en mi entorno)

| Pendiente | Por qué | Cómo |
|---|---|---|
| Ejecuciones en GitHub Actions | Necesitan su repositorio | Ver 5.2 |
| ZAP Baseline | Necesita Docker en ejecución | Ver 5.3 |
| Trivy sobre la imagen | Necesita Docker y descargar su base de datos | Ver 5.4 |
| Fijar acciones por SHA (C-1) | Requiere consultar GitHub | `docs/03` |

Todo lo demás ya está generado en `evidence/` y se regenera con `scripts/run_local_evidence.sh`. **Vuelva a ejecutarlo en su máquina** y use esa salida en el informe: las evidencias deben corresponder al código y versiones que entrega, y fabricar o atribuir mal resultados invalida los apartados.

## 5.2 CI: dos ejecuciones vinculadas a commits

```bash
git init -b main && git add . && git commit -m "feat: API corregida con controles de seguridad"
git remote add origin <su-repo> && git push -u origin main      # corrida base en verde
scripts/switch_to_vulnerable.sh && git push -u origin demo/vulnerable-bloqueo   # corrida 1: DEBE fallar
scripts/restore_fixed.sh && git push                                              # corrida 2: DEBE pasar
git log --oneline --decorate                                                       # hashes para el informe
```
Capture, para cada corrida: lista de jobs con su estado, el job que bloqueó y su mensaje, el hash del commit y la URL de la ejecución. Si algún job falla por una razón distinta a la esperada (por ejemplo, una acción de terceros), corrija y repita; **no suprima el control**.

## 5.3 ZAP Baseline local (laboratorio aislado)

```bash
docker build -t appsec-api:local .
docker network create zapnet
docker run -d --rm --name api --network zapnet -e APP_JWT_SECRET="$(openssl rand -hex 32)" appsec-api:local
mkdir -p evidence/zap && cp .zap/rules.tsv evidence/zap/rules.tsv
docker run --rm --network zapnet -v "$(pwd)/evidence/zap:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://api:8000 -c rules.tsv -r zap-baseline.html -J zap-baseline.json
docker stop api && docker network rm zapnet
```
El exit code 1 = alertas FAIL; 2 = solo WARN; 0 = limpio. Anote cuál obtuvo.

**Limitaciones de cobertura que debería contrastar con SU reporte** (revise las rutas realmente alcanzadas antes de afirmarlas):
1. Baseline es **pasivo**: no lanza ataques activos, por lo que no puede demostrar SQLi ni BOLA.
2. Corre **sin autenticación**: los endpoints protegidos responden 401 y su lógica de autorización queda sin recorrer.
3. Sin definición OpenAPI importada, el spider solo alcanza las rutas enlazadas desde la raíz; los endpoints con parámetros como `/documents/{id}` probablemente no se visitan.

## 5.4 Trivy sobre la imagen

```bash
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest \
  image --severity HIGH,CRITICAL --ignore-unfixed appsec-api:local | tee evidence/trivy.txt
```
Interprete: qué paquetes (SO base o Python), si hay corrección disponible, y qué haría (actualizar la imagen base, fijar versión, aceptar con justificación). Si sale limpio, repórtelo así.

## 5.5 Recorrido interno de una solicitud (3.3.c)

El código está instrumentado de forma natural por `uvicorn --log-level debug`. Para documentarlo sin afirmar que es IAST, ejecute una solicitud y siga: **HTTP → middleware de cabeceras → dependencia `HTTPBearer` → `current_user` (decodifica JWT, `algorithms=["HS256"]`) → handler → `SELECT` → comparación `owner_id` vs `user.id` → 200/403**. Capture el log y señale cada punto con el número de línea de `app/main.py`. Declare expresamente que son trazas locales y no una solución IAST.

## 5.6 Estructura del informe y presupuesto de páginas (total 15–20)

| Sección (mínimo del enunciado) | Páginas | Fuente en este repositorio |
|---|---|---|
| Resumen ejecutivo | 1 | `docs/04` §4.5 |
| Alcance y arquitectura | 1–2 | `docs/01` §1.1–1.2 |
| Riesgos y requisitos | 1–2 | `docs/01` §1.3–1.4 |
| Análisis SAST y SCA | 2 | `docs/02` §2.1, `evidence/semgrep-*`, `pip-audit.json` |
| Inventario SBOM | 1 | `docs/03` §3.3 |
| Pruebas dinámicas y automatizadas | 2–3 | tests, ZAP, `docs/05` §5.5 |
| Hallazgos confirmados | 1–2 | `docs/02` §2.2–2.3 |
| Remediación y retest | 1–2 | `docs/02` §2.4 |
| Integración CI/CD | 2 | workflow, `docs/04` §4.1–4.2 |
| Contenedores e IaC | 1–2 | Dockerfile, Trivy, Checkov |
| Evaluación OPA | 1 | `policy/`, `opa-gate.txt` |
| Indicadores | 1 | `docs/04` §4.3 |
| Decisión de liberación | 1 | `docs/04` §4.5 |
| Conclusiones y referencias | 1 | verifique versiones citadas |

**Regla para cada captura:** herramienta, propósito, resultado *interpretado* y vínculo con el archivo/línea o control que respalda. Una captura sin contexto no suma puntos.

## 5.7 Antes de entregar

- Pruebe que todo se reproduce desde cero en una carpeta limpia siguiendo solo el README.
- Lea cada archivo que entrega y asegúrese de poder explicar cada decisión: el enunciado indica que el uso de herramientas de asistencia no sustituye su responsabilidad sobre el funcionamiento y las conclusiones. Consulte la política del curso sobre cómo declarar ese uso.
- Verifique que las referencias (ASVS 5.0.0, versiones de Semgrep, pip-audit, Checkov, OPA 1.4.2) correspondan a las que usó.
