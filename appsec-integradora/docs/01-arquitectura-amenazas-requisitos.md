# 1. Arquitectura, amenazas y requisitos verificables (sección 3.1)

## 1.1 Aplicación evaluada

API REST en FastAPI con SQLite en memoria. Dos cuentas ficticias con rol `user` (alice, bob) y una con rol `admin`. Recursos: `documents`, asociados a un propietario (`owner_id`).

| Endpoint | Auth | Descripción |
|---|---|---|
| `POST /auth/login` | no | Devuelve JWT (HS256, 15 min) |
| `GET /users/me` | sí | Identidad del token |
| `POST /documents` | sí | Crea documento propio |
| `GET /documents/{id}` | sí | Lee documento (**recurso con propietario**) |
| `GET /documents/search?q=` | sí | Busca por título (**procesa entrada del cliente**) |
| `DELETE /admin/documents/{id}` | rol admin | **Operación protegida** |

Todos los requisitos mínimos del enunciado (autenticación, dos identidades diferenciables, recursos por usuario, operación protegida, endpoint con entrada del cliente) quedan cubiertos.

## 1.2 Diagrama (activos, límites de confianza, flujos)

```mermaid
flowchart LR
  subgraph TB1["Límite de confianza 1: Internet / cliente no confiable"]
    C["Cliente (navegador, curl, ZAP)"]
  end
  subgraph TB2["Límite de confianza 2: proceso de la API"]
    A["FastAPI<br/>validación (pydantic)<br/>verificación JWT<br/>autorización por objeto y por rol"]
  end
  subgraph TB3["Límite de confianza 3: persistencia"]
    D[("SQLite<br/>users (hash PBKDF2)<br/>documents")]
  end
  subgraph TB4["Límite de confianza 4: cadena de suministro / CI"]
    P["PyPI (dependencias)"]
    G["GitHub Actions (pipeline)"]
  end
  C -- "1 HTTP: credenciales / JWT / entradas" --> A
  A -- "2 SQL parametrizado" --> D
  P -. "3 pip install" .-> A
  G -. "4 build, tests, escaneos" .-> A
```

**Activos:** (A1) contenido de los documentos, (A2) credenciales y hashes, (A3) secreto de firma JWT, (A4) integridad del pipeline y de las dependencias.

## 1.3 Matriz de amenazas (≥ 4)

| # | Amenaza | Activo | Condición de riesgo | Impacto | Control propuesto | Verificación |
|---|---|---|---|---|---|---|
| T-1 | Acceso a recursos ajenos (BOLA/IDOR) | A1 | `GET /documents/{id}` no comprueba el propietario | Divulgación de datos de otros usuarios | Autorización por objeto en la capa de servicio | `test_t2` |
| T-2 | Inyección SQL | A1, A2 | Consulta del buscador construida con f-string | Lectura de datos ajenos; potencial modificación | Consultas parametrizadas + validación de longitud | `test_t6`, regla Semgrep |
| T-3 | Elevación de privilegios por rol | A1 | Operación admin accesible a `user` | Borrado de datos de terceros | Comprobación de rol en el servidor | `test_t5` |
| T-4 | Falsificación / robo de token | A3 | Secreto embebido o algoritmo `none` aceptado | Suplantación de cualquier usuario | Secreto desde entorno, `algorithms` fijo, `exp` obligatorio | `test_t3`, regla `jwt-hardcoded-secret` |
| T-5 | Componente de terceros comprometido | A4 | Dependencia o acción de CI maliciosa | Ejecución de código / fuga de secretos del pipeline | pip-audit, SBOM, fijar versiones, acciones por SHA | `pip-audit.json`, SBOM, `docs/03` |
| T-6 | Enumeración de usuarios | A2 | Mensajes de login distintos | Facilita fuerza bruta dirigida | Mensaje y código idénticos | `test_t8` |

## 1.4 Cinco requisitos de seguridad verificables

Los identificadores y el enunciado provienen del CSV oficial de OWASP ASVS 5.0.0 (`OWASP/ASVS`, rama master, `5.0/docs_en`). **Revise que coincidan con la versión que cita en su informe.**

| ID | ASVS 5.0 | Requisito (resumen del estándar) | Criterio de comprobación | Prueba |
|---|---|---|---|---|
| R1 | V8.2.2 | El acceso a datos se restringe a quienes tienen permisos explícitos sobre ese elemento (IDOR) | alice → doc de bob = 403 y sin datos de bob; alice → doc propio = 200 | `test_t1`, `test_t2` |
| R2 | V8.2.1 | El acceso por función se restringe a quienes tienen permiso explícito | `user` → `DELETE /admin/...` = 403 y el doc sigue existiendo; `admin` = 204 | `test_t5` |
| R3 | V1.2.4 | Las consultas usan parámetros / ORM o están protegidas frente a inyección SQL | Payload `' OR '1'='1` nunca devuelve docs ajenos; búsqueda normal intacta | `test_t6`, `test_t7`, Semgrep |
| R4 | V2.2.1 | La entrada se valida según expectativas funcionales o de negocio | Título de 5000 caracteres, id no numérico y `q` de 500 caracteres → 422 | `test_t4` |
| R5 | V16.5.1 (+V6.3.8) | Respuestas genéricas ante errores sensibles; no se deduce si un usuario existe | Sin token / token basura / `alg:none` → 401; login inexistente = login erróneo | `test_t3`, `test_t8` |
