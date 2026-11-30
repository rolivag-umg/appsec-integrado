"""API REST de laboratorio (versión CORREGIDA).

Datos y cuentas ficticios. Solo para ejecución local en un entorno autorizado.
"""
import sqlite3

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.security import create_token, decode_token, hash_password, verify_password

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
    users = [
        (1, "alice", "alice-pass-lab", "user"),
        (2, "bob", "bob-pass-lab", "user"),
        (3, "admin", "admin-pass-lab", "admin"),
    ]
    for uid, name, pwd, role in users:
        db.execute("INSERT INTO users VALUES (?, ?, ?, ?)", (uid, name, hash_password(pwd), role))
    db.execute("INSERT INTO documents VALUES (1, 1, 'Informe de Alice', 'contenido privado de alice')")
    db.execute("INSERT INTO documents VALUES (2, 2, 'Informe de Bob', 'contenido privado de bob')")
    db.commit()
    return db


def create_app() -> FastAPI:
    app = FastAPI(title="API de laboratorio (corregida)")
    db = init_db()

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    @app.exception_handler(Exception)
    async def generic_error(request: Request, exc: Exception):
        # Respuesta genérica: no se exponen trazas ni detalles internos
        return JSONResponse(status_code=500, content={"detail": "Error interno"})

    def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
        if creds is None:
            raise HTTPException(status_code=401, detail="No autenticado")
        try:
            claims = decode_token(creds.credentials)
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="No autenticado")
        return {"id": int(claims["sub"]), "role": claims.get("role", "user")}

    @app.get("/")
    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/auth/login")
    def login(body: LoginIn):
        row = db.execute(
            "SELECT id, password_hash, role FROM users WHERE username = ?", (body.username,)
        ).fetchone()
        # Mismo mensaje para usuario inexistente y contraseña incorrecta
        if row is None or not verify_password(body.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Credenciales inválidas")
        return {"access_token": create_token(row["id"], row["role"]), "token_type": "bearer"}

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
        # CORRECCIÓN (V1.2.4): consulta parametrizada
        rows = db.execute(
            "SELECT id, title FROM documents WHERE owner_id = ? AND title LIKE ?",
            (user["id"], f"%{q}%"),
        ).fetchall()
        return [dict(r) for r in rows]

    @app.get("/documents/{doc_id}")
    def get_document(doc_id: int, user: dict = Depends(current_user)):
        row = db.execute(
            "SELECT id, owner_id, title, content FROM documents WHERE id = ?", (doc_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="No encontrado")
        # CORRECCIÓN (V8.2.2): autorización por objeto
        if row["owner_id"] != user["id"] and user["role"] != "admin":
            raise HTTPException(status_code=403, detail="Acceso denegado")
        return dict(row)

    @app.delete("/admin/documents/{doc_id}", status_code=204)
    def admin_delete_document(doc_id: int, user: dict = Depends(current_user)):
        # V8.2.1: operación restringida por rol
        if user["role"] != "admin":
            raise HTTPException(status_code=403, detail="Acceso denegado")
        cur = db.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
        db.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="No encontrado")

    return app


app = create_app()
