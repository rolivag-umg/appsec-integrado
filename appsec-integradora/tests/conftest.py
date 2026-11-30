"""Fixtures de pruebas.

Por defecto las pruebas se ejecutan contra la versión CORREGIDA (`app.main`).
Para demostrar el "antes" de la remediación, se apunta a la variante vulnerable aislada:

    APP_TARGET=vulnerable_lab.main pytest

Las pruebas son idénticas en ambos casos; lo que cambia es el resultado.
"""
import importlib
import os

import pytest
from fastapi.testclient import TestClient

import sys
from pathlib import Path

TARGET = os.environ.get("APP_TARGET", "app.main")

APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

@pytest.fixture()
def client():
    module = importlib.import_module(TARGET)
    with TestClient(module.create_app(), raise_server_exceptions=False) as c:
        yield c


def _login(client: TestClient, username: str, password: str) -> dict:
    r = client.post("/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture()
def alice(client):
    return _login(client, "alice", "alice-pass-lab")


@pytest.fixture()
def bob(client):
    return _login(client, "bob", "bob-pass-lab")


@pytest.fixture()
def admin(client):
    return _login(client, "admin", "admin-pass-lab")
