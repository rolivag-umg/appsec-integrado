# Casos de prueba de las reglas propias (formato `semgrep --test`).
# Ejecutar:  semgrep --test --config semgrep/rules semgrep/rules
import jwt


def incumple_fstring(db, q):
    # ruleid: appsec.sql-execute-with-dynamic-string
    return db.execute(f"SELECT id FROM documents WHERE title LIKE '%{q}%'")


def incumple_variable_intermedia(db, q):
    # ruleid: appsec.sql-execute-with-dynamic-string
    query = f"SELECT id FROM documents WHERE title = '{q}'"
    return db.execute(query)


def incumple_format(db, q):
    # ruleid: appsec.sql-execute-with-dynamic-string
    return db.execute("SELECT id FROM documents WHERE title = '{}'".format(q))


def incumple_concatenacion(db, q):
    # ruleid: appsec.sql-execute-with-dynamic-string
    return db.execute("SELECT id FROM documents WHERE title = '" + q + "'")


def cumple_parametrizada(db, q):
    # ok: appsec.sql-execute-with-dynamic-string
    return db.execute("SELECT id FROM documents WHERE title LIKE ?", (f"%{q}%",))


def cumple_sql_constante(db):
    # ok: appsec.sql-execute-with-dynamic-string
    return db.execute("SELECT id FROM documents")


def incumple_secreto(payload):
    # ruleid: appsec.jwt-hardcoded-secret
    return jwt.encode(payload, "secret123", algorithm="HS256")


def cumple_secreto_de_entorno(payload, secret_from_env):
    # ok: appsec.jwt-hardcoded-secret
    return jwt.encode(payload, secret_from_env, algorithm="HS256")
