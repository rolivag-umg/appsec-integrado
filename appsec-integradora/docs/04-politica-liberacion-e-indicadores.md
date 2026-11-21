# 4. Criterios de bloqueo, indicadores y decisión de liberación (secciones 3.5 y 3.7)

## 4.1 Criterios de bloqueo (≥ 3) y su justificación

| # | Criterio (bloquea) | Job de CI | Umbral | Justificación |
|---|---|---|---|---|
| B1 | Falla de cualquier prueba automatizada de seguridad | `tests-security` | 0 fallos | Las pruebas codifican los requisitos R1–R5; un fallo es una regresión de control (BOLA, SQLi, rol, entrada, token) |
| B2 | Hallazgo que supera el umbral de la organización | `sast`, `sca-sbom`, `dast` | Semgrep severidad ERROR ≥ 1; pip-audit ≥ 1 vulnerabilidad conocida; ZAP alerta con acción FAIL (`.zap/rules.tsv`: SQLi, XSS reflejado, inyección de comandos) | Severidad alta con vector explotable remotamente |
| B3 | Incumplimiento de política de configuración / dependencias | `policy-iac` | OPA `deny` no vacío; Checkov falla en CKV_AWS_24/20/23 o CKV2_AWS_6 | Configuraciones que exponen servicios a Internet |
| B4 | Imagen con vulnerabilidades graves corregibles | `container` | Trivy HIGH/CRITICAL con corrección disponible | Riesgo conocido y remediable |

**Advertencias (no bloquean, solo se publican):** Checkov completo (`--soft-fail`), reglas comunitarias de Semgrep (`p/python`), ZAP con acción WARN (CSP ausente, contenido cacheable). Los mensajes de los jobs llevan el prefijo `BLOCK ·` o `WARN ·` para diferenciarlos.

El job `release-gate` depende de todos los jobs de bloqueo: si uno falla, no se ejecuta, y la liberación queda impedida.

## 4.2 Ejecuciones demostradas (rellenar con SUS corridas reales)

| Ejecución | Commit (hash) | Qué contiene | Resultado esperado | Enlace a la corrida | Resultado real |
|---|---|---|---|---|---|
| 1 — bloqueo | **PENDIENTE: sin commit remoto** | `scripts/switch_to_vulnerable.sh` (BOLA + SQLi) | `tests-security` ✗ y `sast` ✗ → `release-gate` no corre | **PENDIENTE: sin URL de corrida** | No ejecutada: la copia del paquete no tiene remoto GitHub configurado |
| 2 — corrección | **PENDIENTE: sin commit remoto** | `scripts/restore_fixed.sh` | Todos los jobs ✓ → `release-gate` ✓ | **PENDIENTE: sin URL de corrida** | No ejecutada: requiere el remoto y completar la primera corrida |

> La configuración por sí sola no cuenta como evidencia (enunciado, 3.5). No deje esta tabla con campos vacíos.

## 4.3 Indicadores

Los valores marcados **medido** salen de las ejecuciones locales de esta entrega (`evidence/`). Los marcados **PENDIENTE** requieren que usted corra la herramienta; no se estimaron.

| Indicador | Valor | Origen |
|---|---|---|
| Controles de seguridad definidos | 5 (R1–R5) | `docs/01` |
| Controles con ≥ 1 prueba automatizada | 5 de 5 (100 %) | `tests/test_security.py` |
| Pruebas automatizadas (corregida / vulnerable) | 8/8 pasan · 6/8 pasan (fallan t2, t6) | **medido** `evidence/pytest-*.txt` |
| Hallazgos validados por categoría | Autorización: 1 (D1) · Inyección: 1 (D2) · Gestión de secretos: 1 | **medido** + revisión |
| Hallazgos corregidos / pendientes | 3 corregidos / 0 pendientes en `app/` | **medido** (Semgrep 0 en `app/`) |
| Regla Semgrep propia (caso que incumple / que cumple) | 2/2 reglas, 8 casos pasan | **medido** `evidence/semgrep-test.txt` |
| Vulnerabilidades en dependencias | 0 (15 dependencias auditadas) | **medido** `evidence/pip-audit.json` |
| Componentes en el SBOM | 16 (CycloneDX 1.6) | **medido** `evidence/sbom.cdx.json` |
| Política OPA | 4/4 pruebas; `infra/insecure` denegada (exit 1), `infra/secure` permitida (exit 0) | **medido** `evidence/opa-*.txt` |
| Checkov antes → después (todos los checks) | 8 pasan / 12 fallan → 19 pasan / 6 fallan | **medido** `evidence/checkov-*.txt` |
| Checkov, checks críticos (bloqueantes) | insecure 0/4 · secure 4/4 | **medido** |
| ZAP Baseline | `________` alertas FAIL / WARN | **PENDIENTE** |
| Trivy HIGH/CRITICAL corregibles | `________` | **PENDIENTE** |
| Ejecuciones de CI (bloqueo y éxito) | `________` | **PENDIENTE** |

**Limitaciones de medición que debe declarar:** (1) la cobertura mide controles definidos con prueba, no cobertura de código; (2) pip-audit refleja la base de vulnerabilidades en la fecha de ejecución; (3) ZAP Baseline es pasivo y sin autenticación (ver `docs/05`); (4) los checks de Checkov no marcados como bloqueantes siguen fallando en `infra/secure` (6): ver riesgos residuales.

## 4.4 Riesgos residuales (reales, no inventados)

| Riesgo | Detalle | Tratamiento propuesto |
|---|---|---|
| Sin límite de intentos de login | No hay anti-automatización (ASVS V2.4.1) | Rate limiting en gateway o middleware antes de producción |
| Tokens sin revocación | JWT de 15 min sin lista de revocación (V7.4.1 aplica a sesiones) | Aceptar con TTL corto, o añadir revocación si hay datos sensibles |
| Sin TLS en la app | Se asume terminación TLS en proxy/ingress | Exigirlo en el despliegue; verificar con política |
| Persistencia en memoria | Laboratorio; no hay migraciones ni cifrado en reposo | Fuera de alcance del laboratorio |
| 6 checks de Checkov sin cumplir en `infra/secure` | Notificaciones, logging, lifecycle, replicación, KMS del bucket, SG sin recurso adjunto | Mejoras de endurecimiento; no explotables directamente en este laboratorio |
| Mantenimiento de pins SHA en CI | Los commits fijados son inmutables; nuevos cambios requieren revisión del origen y actualización controlada | Revisar Dependabot y releases firmados antes de actualizar |

## 4.5 Decisión de liberación

**Estado con la evidencia de esta entrega: CONDICIONAR.**

Razonamiento: los controles de aplicación (R1–R5), SAST, SCA, SBOM, IaC y política OPA están ejecutados y verificados localmente, y los defectos D1/D2 están corregidos con retest. Pero no hay todavía evidencia de **ZAP, Trivy ni de las dos corridas de CI**, que el enunciado exige para considerar la liberación respaldada.

**Cuando complete esos tres puntos, la decisión se ajusta así:**
- **Aprobar con riesgos aceptados** si: ZAP sin alertas FAIL, Trivy sin HIGH/CRITICAL corregibles, las dos corridas CI coinciden con lo esperado (bloqueo y éxito) y se documentan los riesgos residuales de 4.4 con responsable y fecha.
- **Condicionar** si queda algún WARN que afecte un requisito R1–R5 o se mantiene una vulnerabilidad corregible en la imagen: liberar solo tras corregirla.
- **Rechazar** si ZAP o las pruebas muestran un FAIL explotable sin corrección.



