"""!!! VERSIÓN DELIBERADAMENTE VULNERABLE — SOLO PARA LABORATORIO !!!

Esta variante existe únicamente para demostrar los defectos ANTES de la corrección.
- NO debe desplegarse ni exponerse a Internet.
- NO es la implementación entregada para liberación (esa es `app/main.py`).
- Datos y cuentas ficticios.

Defectos intencionales (confirmados con pruebas, ver tests/):
  D1  BOLA/IDOR  en GET /documents/{id}      (falta autorización por objeto)
  D2  SQL injection en GET /documents/search (consulta construida con f-string)
Además contiene un secreto JWT embebido (hallazgo de SAST; ver docs/hallazgos.md).
"""
import sqlite3
import time

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.security import hash_password, verify_password

JWT_SECRET = "secret123"  # VULNERABLE: secreto embebido en el código
bearer = HTTPBearer(auto_error=False)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=128)


class DocumentIn(BaseModel):
    title: str = Field(min_length=1, max_length=100)
    content: str = Field(default="", max_length=2000)


def init_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT);
        CREATE TABLE documents (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, content TEXT);
        """
    )
    for uid, name, pwd, role in [
        (1, "alice", "alice-pass-lab", "user"),
        (2, "bob", "bob-pass-lab", "user"),
        (3, "admin", "admin-pass-lab", "admin"),
    ]:
        db.execute("INSERT INTO users VALUES (?, ?, ?, ?)", (uid, name, hash_password(pwd), role))
    db.execute("INSERT INTO documents VALUES (1, 1, 'Informe de Alice', 'contenido privado de alice')")
    db.execute("INSERT INTO documents VALUES (2, 2, 'Informe de Bob', 'contenido privado de bob')")
    db.commit()
    return db


def create_app() -> FastAPI:
    app = FastAPI(title="API de laboratorio (VULNERABLE - aislada)")
    db = init_db()

    def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
        if creds is None:
            raise HTTPException(status_code=401, detail="No autenticado")
        try:
            claims = jwt.decode(creds.credentials, JWT_SECRET, algorithms=["HS256"])
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="No autenticado")
        return {"id": int(claims["sub"]), "role": claims.get("role", "user")}

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/auth/login")
    def login(body: LoginIn):
        row = db.execute(
            "SELECT id, password_hash, role FROM users WHERE username = ?", (body.username,)
        ).fetchone()
        if row is None or not verify_password(body.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Credenciales inválidas")
        now = int(time.time())
        token = jwt.encode(
            {"sub": str(row["id"]), "role": row["role"], "iat": now, "exp": now + 900},
            JWT_SECRET,
            algorithm="HS256",
        )
        return {"access_token": token, "token_type": "bearer"}

    @app.get("/users/me")
    def me(user: dict = Depends(current_user)):
        return user

    @app.post("/documents", status_code=201)
    def create_document(body: DocumentIn, user: dict = Depends(current_user)):
        cur = db.execute(
            "INSERT INTO documents (owner_id, title, content) VALUES (?, ?, ?)",
            (user["id"], body.title, body.content),
        )
        db.commit()
        return {"id": cur.lastrowid, "title": body.title}

    @app.get("/documents/search")
    def search_documents(q: str = Query(min_length=1, max_length=50), user: dict = Depends(current_user)):
        # VULNERABLE (D2): concatenación de entrada del cliente en la consulta SQL
        rows = db.execute(
            f"SELECT id, title FROM documents WHERE owner_id = {user['id']} AND title LIKE '%{q}%'"
        ).fetchall()
        return [dict(r) for r in rows]

    @app.get("/documents/{doc_id}")
    def get_document(doc_id: int, user: dict = Depends(current_user)):
        row = db.execute(
            "SELECT id, owner_id, title, content FROM documents WHERE id = ?", (doc_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="No encontrado")
        # VULNERABLE (D1): no se comprueba que el documento pertenezca al usuario
        return dict(row)

    @app.delete("/admin/documents/{doc_id}", status_code=204)
    def admin_delete_document(doc_id: int, user: dict = Depends(current_user)):
        if user["role"] != "admin":
            raise HTTPException(status_code=403, detail="Acceso denegado")
        cur = db.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
        db.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="No encontrado")

    return app


app = create_app()
