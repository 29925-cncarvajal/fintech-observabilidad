"""
API de Transacciones (protegida con JWT RS256 emitido por auth-service)

Endpoints:
  GET  /api/pagos        -> lista de pagos            (roles: admin)
  POST /api/pagos        -> crea un pago              (roles: admin, cliente)
  GET  /api/pagos/mios   -> pagos del usuario actual  (roles: admin, cliente)
  GET  /api/error        -> simula un fallo interno (HTTP 500)   (requiere token)
  GET  /api/lento        -> simula degradación (latencia 2-3 s)   (requiere token)
  GET  /health           -> healthcheck (público, incluye la conexión a PostgreSQL)
  GET  /metrics          -> métricas Prometheus (público, solo red interna)

Persistencia: tabla "pagos" en PostgreSQL.
"""
import logging
import os
import random
import threading
import time
import uuid
from functools import wraps

import jwt
import requests
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from flask import Flask, Response, g, jsonify, request
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

SERVICE_NAME = "transactions-api"
AUTH_URL = os.getenv("AUTH_SERVICE_URL", "http://auth-service:5000")
ISSUER = os.getenv("JWT_ISSUER", "fintech-auth")
AUDIENCE = os.getenv("JWT_AUDIENCE", "fintech-api")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [api] %(message)s")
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
AUTH_REJECTIONS = Counter(
    "auth_token_rejections_total", "Tokens rechazados por la API", ["service", "reason"]
)
PAYMENTS = Counter("payments_created_total", "Pagos creados", ["service"])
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


# ---------------------------------------------------------------- Llave pública
_public_key = None
_key_lock = threading.Lock()


def get_public_key():
    """Descarga (y cachea) la llave pública del servicio de identidad."""
    global _public_key
    if _public_key is None:
        with _key_lock:
            if _public_key is None:
                last_exc = None
                for attempt in range(10):
                    try:
                        r = requests.get(f"{AUTH_URL}/auth/public-key", timeout=3)
                        r.raise_for_status()
                        _public_key = r.text
                        log.info("Llave pública obtenida de %s", AUTH_URL)
                        break
                    except requests.RequestException as exc:
                        last_exc = exc
                        time.sleep(1 + attempt)
                if _public_key is None:
                    raise RuntimeError(f"No se pudo obtener la llave pública: {last_exc}")
    return _public_key


def _error(status: int, message: str, **extra):
    resp = jsonify(error=message, **extra)
    resp.status_code = status
    if status == 401:
        resp.headers["WWW-Authenticate"] = 'Bearer realm="fintech"'
    return resp


def require_auth(*roles):
    """Exige Authorization: Bearer <JWT>. 401 si falta/es inválido, 403 si el rol no alcanza."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                AUTH_REJECTIONS.labels(SERVICE_NAME, "sin_token").inc()
                return _error(401, "Falta el encabezado Authorization: Bearer <token>")
            token = header.split(" ", 1)[1].strip()
            try:
                claims = jwt.decode(
                    token,
                    get_public_key(),
                    algorithms=["RS256"],  # se fija el algoritmo: evita ataques alg=none / HS256
                    audience=AUDIENCE,
                    issuer=ISSUER,
                    options={"require": ["exp", "iat", "sub", "role"]},
                )
            except jwt.ExpiredSignatureError:
                AUTH_REJECTIONS.labels(SERVICE_NAME, "expirado").inc()
                return _error(401, "Token expirado")
            except jwt.InvalidTokenError as exc:
                AUTH_REJECTIONS.labels(SERVICE_NAME, "invalido").inc()
                log.warning("Token rechazado: %s ip=%s", exc, request.remote_addr)
                return _error(401, "Token inválido")

            if roles and claims.get("role") not in roles:
                AUTH_REJECTIONS.labels(SERVICE_NAME, "rol_insuficiente").inc()
                return _error(403, "Rol insuficiente", requerido=list(roles), actual=claims.get("role"))

            g.user = claims
            return fn(*args, **kwargs)

        return wrapper

    return decorator


# ---------------------------------------------------------------- Base de datos
DB_CONNINFO = make_conninfo(
    host=os.getenv("DB_HOST", "postgres"),
    port=os.getenv("DB_PORT", "5432"),
    dbname=os.getenv("POSTGRES_DB", "fintech"),
    user=os.getenv("POSTGRES_USER", "fintech"),
    password=os.getenv("POSTGRES_PASSWORD", ""),
    connect_timeout=3,
)
# El pool se abre sin bloquear: si PostgreSQL tarda en arrancar, reintenta en segundo plano.
pool = ConnectionPool(DB_CONNINFO, min_size=1, max_size=8, open=True, kwargs={"row_factory": dict_row})


def db():
    """Devuelve una conexión del pool (hace commit al salir del bloque with)."""
    return pool.connection(timeout=5)


def _serializar(p: dict) -> dict:
    return {
        "id": p["id"],
        "usuario": p["usuario"],
        "monto": float(p["monto"]),
        "moneda": p["moneda"].strip(),
        "estado": p["estado"],
        "fecha": p["fecha"].isoformat(),
    }


@app.errorhandler(Exception)
def _db_or_unexpected_error(exc):
    from werkzeug.exceptions import HTTPException
    if isinstance(exc, HTTPException):
        return exc
    DB_ERRORS.labels(SERVICE_NAME).inc()
    log.error("Error inesperado: %s", exc)
    return _error(503, "Servicio no disponible temporalmente")


# ---------------------------------------------------------------- Endpoints
@app.get("/api/pagos")
@require_auth("admin")
def listar_pagos():
    with db() as conn:
        rows = conn.execute("SELECT * FROM pagos ORDER BY fecha DESC LIMIT 200").fetchall()
    return jsonify(pagos=[_serializar(r) for r in rows], solicitado_por=g.user["sub"])


@app.get("/api/pagos/mios")
@require_auth("admin", "cliente")
def mis_pagos():
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM pagos WHERE usuario = %s ORDER BY fecha DESC", (g.user["sub"],)
        ).fetchall()
    return jsonify(pagos=[_serializar(r) for r in rows], usuario=g.user["sub"])


@app.post("/api/pagos")
@require_auth("admin", "cliente")
def crear_pago():
    data = request.get_json(silent=True) or {}
    try:
        monto = float(data.get("monto", 0))
    except (TypeError, ValueError):
        monto = 0
    if monto <= 0:
        return _error(400, "El campo 'monto' debe ser un número mayor que 0")
    moneda = str(data.get("moneda", "COP")).upper()[:3]
    with db() as conn:
        row = conn.execute(
            """INSERT INTO pagos (id, usuario, monto, moneda, estado)
               VALUES (%s, %s, %s, %s, 'aprobado') RETURNING *""",
            (f"pay_{uuid.uuid4().hex[:8]}", g.user["sub"], monto, moneda),
        ).fetchone()
    PAYMENTS.labels(SERVICE_NAME).inc()
    return jsonify(_serializar(row)), 201


@app.get("/api/error")
@require_auth("admin", "cliente")
def forzar_error():
    log.error("Fallo simulado en /api/error solicitado por %s", g.user["sub"])
    return _error(500, "Error interno simulado: base de datos de transacciones no disponible")


@app.get("/api/lento")
@require_auth("admin", "cliente")
def respuesta_lenta():
    espera = random.uniform(2.0, 3.0)
    time.sleep(espera)
    return jsonify(mensaje="Respuesta lenta simulada", segundos=round(espera, 2))


@app.get("/health")
def health():
    try:
        with db() as conn:
            conn.execute("SELECT 1")
        return jsonify(status="ok", service=SERVICE_NAME, database="ok")
    except Exception:  # noqa: BLE001
        return jsonify(status="degradado", service=SERVICE_NAME, database="error"), 503


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5001")))
