"""
Servicio de Identidad (Opción A - JWT propio con RS256)

Endpoints:
  POST /auth/login        -> valida credenciales y emite un JWT firmado (RS256)
  GET  /auth/verify       -> valida un JWT (header Authorization: Bearer <token>)
  GET  /auth/public-key   -> llave pública PEM para que otros servicios validen la firma
  GET  /.well-known/jwks.json -> la misma llave en formato JWKS
  GET  /health            -> healthcheck
  GET  /metrics           -> métricas Prometheus
"""
import base64
import datetime as dt
import logging
import os
import time
import uuid

import jwt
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


# ---------------------------------------------------------------- Usuarios demo
# Las contraseñas vienen de variables de entorno y se guardan solo como hash.
USERS = {
    "admin": {
        "password_hash": generate_password_hash(os.getenv("DEMO_ADMIN_PASSWORD", "Admin123!")),
        "role": "admin",
        "name": "Administrador Fintech",
    },
    "cliente": {
        "password_hash": generate_password_hash(os.getenv("DEMO_CLIENT_PASSWORD", "Cliente123!")),
        "role": "cliente",
        "name": "Cliente Demo",
    },
}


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

    user = USERS.get(username)
    if not user or not check_password_hash(user["password_hash"], password):
        LOGIN_FAILURES.labels(SERVICE_NAME, username if user else "desconocido").inc()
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
    return jsonify(status="ok", service=SERVICE_NAME)


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
