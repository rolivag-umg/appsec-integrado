"""Pruebas automatizadas de seguridad.

Cada prueba documenta: condiciones de entrada, comportamiento esperado y aserciones objetivas.
Mapeo ASVS 5.0 en docs/requisitos.md (R1..R5).
"""
import base64
import json

# Datos sembrados: documento 1 pertenece a alice, documento 2 pertenece a bob.


def test_t1_acceso_legitimo_a_recurso_propio(client, alice):
    """R1 (V8.2.2) positivo.
    Entrada: alice solicita su propio documento (id=1).
    Esperado: 200 y el contenido de alice."""
    r = client.get("/documents/1", headers=alice)
    assert r.status_code == 200
    assert r.json()["title"] == "Informe de Alice"


def test_t2_denegacion_de_recurso_ajeno_bola(client, alice):
    """R1 (V8.2.2) negativo — BOLA/IDOR.
    Entrada: alice solicita el documento de bob (id=2).
    Esperado: 403 y ningún dato de bob en la respuesta."""
    r = client.get("/documents/2", headers=alice)
    assert r.status_code == 403
    assert "bob" not in r.text.lower()


def test_t3_solicitud_sin_autenticacion_valida(client):
    """R5 (V16.5.1) / autenticación.
    Entrada: sin token, con token basura y con token 'alg: none' forjado.
    Esperado: siempre 401."""
    assert client.get("/documents/1").status_code == 401
    assert client.get("/documents/1", headers={"Authorization": "Bearer abc.def.ghi"}).status_code == 401

    def b64(d: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    forged = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({'sub': '3', 'role': 'admin'})}."
    assert client.get("/users/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_t4_entrada_inesperada_es_rechazada(client, alice):
    """R4 (V2.2.1).
    Entrada: título de 5000 caracteres; id no numérico; consulta de búsqueda demasiado larga.
    Esperado: 422 en todos los casos (validación en la capa de servicio)."""
    assert client.post("/documents", json={"title": "x" * 5000}, headers=alice).status_code == 422
    assert client.get("/documents/no-es-un-numero", headers=alice).status_code == 422
    assert client.get("/documents/search", params={"q": "a" * 500}, headers=alice).status_code == 422


def test_t5_operacion_restringida_por_rol(client, alice, admin):
    """R2 (V8.2.1).
    Entrada: alice (rol user) y admin intentan borrar el documento 2.
    Esperado: alice recibe 403 y el documento sigue existiendo; admin recibe 204."""
    assert client.delete("/admin/documents/2", headers=alice).status_code == 403
    assert client.get("/documents/2", headers=admin).status_code == 200
    assert client.delete("/admin/documents/2", headers=admin).status_code == 204
    assert client.get("/documents/2", headers=admin).status_code == 404


def test_t6_inyeccion_sql_no_filtra_datos_ajenos(client, alice):
    """R3 (V1.2.4) — SQL injection.
    Entrada: payload clásico en el parámetro q del buscador.
    Esperado: el resultado nunca incluye documentos de bob."""
    payload = "zzz%' OR '1'='1' -- "
    r = client.get("/documents/search", params={"q": payload}, headers=alice)
    assert r.status_code in (200, 422)
    assert "Informe de Bob" not in r.text


def test_t7_busqueda_legitima_conserva_funcionalidad(client, alice):
    """R3 positivo (prueba de regresión): la búsqueda normal sigue funcionando."""
    r = client.get("/documents/search", params={"q": "Alice"}, headers=alice)
    assert r.status_code == 200
    assert [d["id"] for d in r.json()] == [1]


def test_t8_login_no_revela_si_el_usuario_existe(client):
    """R5 (V6.3.8/V16.5.1).
    Entrada: usuario inexistente vs. contraseña incorrecta.
    Esperado: mismo código y mismo mensaje."""
    a = client.post("/auth/login", json={"username": "nadie", "password": "x"})
    b = client.post("/auth/login", json={"username": "alice", "password": "incorrecta"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()
