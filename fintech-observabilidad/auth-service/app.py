"""
Servicio de Identidad (Opción A - JWT propio con RS256)

Endpoints:
  POST /auth/login        -> valida credenciales y emite un JWT firmado (RS256)
  GET  /auth/verify       -> valida un JWT (header Authorization: Bearer <token>)
  GET  /auth/public-key   -> llave pública PEM para que otros servicios validen la firma
  GET  /.well-known/jwks.json -> la misma llave en formato JWKS
  GET  /health            -> healthcheck (incluye la conexión a PostgreSQL)
  GET  /metrics           -> métricas Prometheus

Persistencia (PostgreSQL):
  usuarios        -> usuarios, rol y hash de la contraseña
  intentos_login  -> auditoría de cada intento de login (exitoso o fallido)
"""
import base64
import datetime as dt
import logging
import os
import time
import uuid

import jwt
import psycopg
from psycopg.conninfo import make_conninfo
from psycopg_pool import ConnectionPool
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, Response, g, jsonify, request
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from werkzeug.security import check_password_hash, generate_password_hash

SERVICE_NAME = "auth-service"
ISSUER = os.getenv("JWT_ISSUER", "fintech-auth")
AUDIENCE = os.getenv("JWT_AUDIENCE", "fintech-api")
DEFAULT_TTL = int(os.getenv("JWT_EXP_SECONDS", "300"))
MAX_TTL = 3600

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [auth] %(message)s")
log = logging.getLogger(__name__)

app = Flask(__name__)

# ---------------------------------------------------------------- Métricas
REQUESTS = Counter(
    "http_requests_total",
    "Total de peticiones HTTP",
    ["service", "method", "endpoint", "status"],
)
LATENCY = Histogram(
    "http_request_duration_seconds",
    "Latencia de las peticiones HTTP",
    ["service", "endpoint"],
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 10),
)
LOGIN_FAILURES = Counter(
    "auth_login_failures_total", "Intentos de login fallidos", ["service", "username"]
)
DB_ERRORS = Counter("db_errors_total", "Errores al consultar la base de datos", ["service"])


@app.before_request
def _start_timer():
    g.start = time.perf_counter()


@app.after_request
def _record_metrics(response):
    endpoint = request.url_rule.rule if request.url_rule else "unknown"
    if endpoint != "/metrics":
        elapsed = time.perf_counter() - g.get("start", time.perf_counter())
        REQUESTS.labels(SERVICE_NAME, request.method, endpoint, str(response.status_code)).inc()
        LATENCY.labels(SERVICE_NAME, endpoint).observe(elapsed)
    return response


# ---------------------------------------------------------------- Llaves RSA
def _load_or_generate_keys():
    path = os.getenv("JWT_PRIVATE_KEY_PATH", "/keys/private.pem")
    if os.path.exists(path):
        with open(path, "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)
        log.info("Llave privada cargada desde %s", path)
    else:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        log.warning("No se encontró %s: se generó un par de llaves temporal en memoria", path)
    return private_key


PRIVATE_KEY = _load_or_generate_keys()
PUBLIC_KEY = PRIVATE_KEY.public_key()
PUBLIC_PEM = PUBLIC_KEY.public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
).decode()
KID = uuid.uuid5(uuid.NAMESPACE_DNS, PUBLIC_PEM).hex[:16]


def _b64url_uint(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# ---------------------------------------------------------------- Base de datos
DB_CONNINFO = make_conninfo(
    host=os.getenv("DB_HOST", "postgres"),
    port=os.getenv("DB_PORT", "5432"),
    dbname=os.getenv("POSTGRES_DB", "fintech"),
    user=os.getenv("POSTGRES_USER", "fintech"),
    password=os.getenv("POSTGRES_PASSWORD", ""),
    connect_timeout=3,
)
pool = ConnectionPool(DB_CONNINFO, min_size=1, max_size=8, open=False)

# Usuarios de demostración: las contraseñas vienen de .env y en la base se guarda solo el hash.
DEMO_USERS = [
    ("admin", os.getenv("DEMO_ADMIN_PASSWORD", "Admin123!"), "admin", "Administrador Fintech"),
    ("cliente", os.getenv("DEMO_CLIENT_PASSWORD", "Cliente123!"), "cliente", "Cliente Demo"),
]


def _init_db():
    """Espera a que PostgreSQL esté listo y crea/actualiza los usuarios demo."""
    for attempt in range(1, 31):
        try:
            with psycopg.connect(DB_CONNINFO) as conn:
                for username, password, role, name in DEMO_USERS:
                    conn.execute(
                        """INSERT INTO usuarios (username, password_hash, rol, nombre)
                           VALUES (%s, %s, %s, %s)
                           ON CONFLICT (username) DO UPDATE
                           SET password_hash = EXCLUDED.password_hash,
                               rol = EXCLUDED.rol, nombre = EXCLUDED.nombre""",
                        (username, generate_password_hash(password), role, name),
                    )
            log.info("Base de datos lista: usuarios demo sincronizados")
            break
        except psycopg.Error as exc:
            log.warning("PostgreSQL no disponible (intento %s/30): %s", attempt, exc)
            time.sleep(2)
    else:
        raise RuntimeError("No se pudo conectar a PostgreSQL")
    pool.open()


def _get_user(username: str):
    with pool.connection(timeout=5) as conn:
        row = conn.execute(
            "SELECT password_hash, rol, nombre FROM usuarios WHERE username = %s AND activo",
            (username,),
        ).fetchone()
    if row is None:
        return None
    return {"password_hash": row[0], "role": row[1], "name": row[2]}


def _audit_login(username: str, exitoso: bool, motivo: str):
    try:
        with pool.connection(timeout=5) as conn:
            conn.execute(
                "INSERT INTO intentos_login (username, ip, exitoso, motivo) VALUES (%s, %s, %s, %s)",
                (username[:50], request.headers.get("X-Forwarded-For", request.remote_addr), exitoso, motivo),
            )
    except Exception as exc:  # noqa: BLE001 - la auditoría no debe tumbar el login
        DB_ERRORS.labels(SERVICE_NAME).inc()
        log.error("No se pudo registrar el intento de login: %s", exc)


_init_db()


def _error(status: int, message: str, **extra):
    body = {"error": message, **extra}
    resp = jsonify(body)
    resp.status_code = status
    if status == 401:
        resp.headers["WWW-Authenticate"] = 'Bearer realm="fintech"'
    return resp


def _decode_token(token: str) -> dict:
    return jwt.decode(
        token,
        PUBLIC_KEY,
        algorithms=["RS256"],
        audience=AUDIENCE,
        issuer=ISSUER,
        options={"require": ["exp", "iat", "sub", "role"]},
    )


# ---------------------------------------------------------------- Endpoints
@app.post("/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))

    try:
        user = _get_user(username)
    except Exception as exc:  # noqa: BLE001
        DB_ERRORS.labels(SERVICE_NAME).inc()
        log.error("Error consultando usuarios: %s", exc)
        return _error(503, "Base de datos no disponible")

    if not user or not check_password_hash(user["password_hash"], password):
        LOGIN_FAILURES.labels(SERVICE_NAME, username if user else "desconocido").inc()
        _audit_login(username, False, "clave_incorrecta" if user else "usuario_inexistente")
        log.warning("Login fallido para usuario=%r ip=%s", username, request.remote_addr)
        return _error(401, "Credenciales inválidas")

    # ttl_seconds opcional: permite pedir tokens de vida corta (útil para demostrar expiración)
    try:
        ttl = int(data.get("ttl_seconds", DEFAULT_TTL))
    except (TypeError, ValueError):
        ttl = DEFAULT_TTL
    ttl = max(1, min(ttl, MAX_TTL))

    now = dt.datetime.now(dt.timezone.utc)
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": username,
        "name": user["name"],
        "role": user["role"],
        "iat": now,
        "nbf": now,
        "exp": now + dt.timedelta(seconds=ttl),
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(claims, PRIVATE_KEY, algorithm="RS256", headers={"kid": KID})
    _audit_login(username, True, "ok")
    log.info("Login exitoso usuario=%s rol=%s ttl=%ss", username, user["role"], ttl)
    return jsonify(access_token=token, token_type="Bearer", expires_in=ttl, role=user["role"])


@app.get("/auth/verify")
def verify():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return _error(401, "Falta el encabezado Authorization: Bearer <token>")
    token = header.split(" ", 1)[1].strip()
    try:
        claims = _decode_token(token)
    except jwt.ExpiredSignatureError:
        return _error(401, "Token expirado")
    except jwt.InvalidTokenError as exc:
        return _error(401, "Token inválido", detalle=str(exc))

    required_role = request.args.get("role")
    if required_role and claims.get("role") != required_role:
        return _error(403, "Rol insuficiente", requerido=required_role, actual=claims.get("role"))
    return jsonify(valid=True, claims=claims)


@app.get("/auth/public-key")
def public_key():
    return Response(PUBLIC_PEM, mimetype="application/x-pem-file")


@app.get("/.well-known/jwks.json")
def jwks():
    numbers = PUBLIC_KEY.public_numbers()
    return jsonify(
        keys=[
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": KID,
                "n": _b64url_uint(numbers.n),
                "e": _b64url_uint(numbers.e),
            }
        ]
    )


@app.get("/health")
def health():
    try:
        with pool.connection(timeout=2) as conn:
            conn.execute("SELECT 1")
        db = "ok"
    except Exception:  # noqa: BLE001
        db = "error"
    status = 200 if db == "ok" else 503
    return jsonify(status="ok" if db == "ok" else "degradado", service=SERVICE_NAME, database=db), status


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
