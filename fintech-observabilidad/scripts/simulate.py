#!/usr/bin/env python3
"""
Simulación de incidentes - Fintech (solo usa la librería estándar de Python 3).

Escenarios:
  normal     -> login correcto, obtención del JWT y consumo válido (200 OK) de la API
  seguridad  -> 15 logins con clave incorrecta + tokens alterados/expirados/sin rol  => Alerta 2
  operativo  -> invocaciones repetidas a /api/error (HTTP 500)                     => Alerta 1
  latencia   -> invocaciones a /api/lento (p95 > 2 s)                               => Alerta 1b (opcional)
  todo       -> normal + seguridad + operativo, con espera para ver los RESOLVED

Uso:
  python3 scripts/simulate.py --host <IP_PUBLICA_EC2> todo
  python3 scripts/simulate.py --host localhost seguridad

Las credenciales se leen de las variables de entorno DEMO_CLIENT_PASSWORD y DEMO_ADMIN_PASSWORD
(o del archivo .env en la raíz del proyecto si existe).
"""
import argparse
import base64
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

COLORS = {"ok": "\033[92m", "warn": "\033[93m", "err": "\033[91m", "info": "\033[96m", "end": "\033[0m"}
if os.name == "nt":
    os.system("")  # habilita colores ANSI en la consola de Windows


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def say(msg: str, kind: str = "info") -> None:
    print(f"{COLORS[kind]}[{now()}] {msg}{COLORS['end']}", flush=True)


def load_env_file() -> None:
    env = pathlib.Path(__file__).resolve().parent.parent / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


def http(method: str, url: str, body=None, token=None, timeout=15):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read() or b"{}")
        except json.JSONDecodeError:
            payload = {}
        return e.code, payload
    except urllib.error.URLError as e:
        say(f"No se pudo conectar a {url}: {e.reason}", "err")
        sys.exit(1)


class Cliente:
    def __init__(self, host: str, auth_port: int, api_port: int):
        self.auth = f"http://{host}:{auth_port}"
        self.api = f"http://{host}:{api_port}"
        self.user = "cliente"
        self.password = os.getenv("DEMO_CLIENT_PASSWORD", "Cliente123!")
        self.admin_password = os.getenv("DEMO_ADMIN_PASSWORD", "Admin123!")

    def login(self, user=None, password=None, ttl=None):
        body = {"username": user or self.user, "password": password or self.password}
        if ttl:
            body["ttl_seconds"] = ttl
        return http("POST", f"{self.auth}/auth/login", body)


def tamper(token: str) -> str:
    """Altera el payload del JWT (cambia el rol a admin) sin volver a firmarlo."""
    header, payload, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["role"] = "admin"
    new_payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"{header}.{new_payload}.{signature}"


# ------------------------------------------------------------------ Escenarios
def escenario_normal(c: Cliente) -> str:
    say("=== ESCENARIO 1: FLUJO NORMAL ===")
    status, data = c.login()
    if status != 200:
        say(f"Login falló ({status}): {data}. Revisa DEMO_CLIENT_PASSWORD.", "err")
        sys.exit(1)
    token = data["access_token"]
    say(f"POST /auth/login -> {status} | rol={data['role']} expira_en={data['expires_in']}s", "ok")
    say(f"JWT (primeros 60 caracteres): {token[:60]}...")

    status, data = http("GET", f"{c.auth}/auth/verify", token=token)
    say(f"GET  /auth/verify -> {status} | sub={data.get('claims', {}).get('sub')}", "ok" if status == 200 else "err")

    status, data = http("GET", f"{c.api}/api/pagos/mios", token=token)
    say(f"GET  /api/pagos/mios -> {status} | {len(data.get('pagos', []))} pagos", "ok" if status == 200 else "err")

    status, data = http("POST", f"{c.api}/api/pagos", {"monto": 250000, "moneda": "COP"}, token=token)
    say(f"POST /api/pagos -> {status} | id={data.get('id')}", "ok" if status == 201 else "err")

    status, data = c.login("admin", c.admin_password)
    if status == 200:
        s2, d2 = http("GET", f"{c.api}/api/pagos", token=data["access_token"])
        say(f"GET  /api/pagos (admin) -> {s2} | {len(d2.get('pagos', []))} pagos en total", "ok" if s2 == 200 else "err")

    for _ in range(10):  # algo de tráfico sano para las gráficas
        http("GET", f"{c.api}/api/pagos/mios", token=token)
    say("Flujo normal completado: autenticación + JWT + consumo 200 OK", "ok")
    return token


def escenario_seguridad(c: Cliente, valid_token: str) -> None:
    say("=== ESCENARIO 2: INCIDENTE DE SEGURIDAD (fuerza bruta / tokens manipulados) ===", "warn")
    codes = []
    for i in range(1, 16):
        status, _ = c.login(password=f"clave-incorrecta-{i}")
        codes.append(status)
        say(f"[{i:02d}/15] POST /auth/login con clave incorrecta -> {status}", "warn")
        time.sleep(0.2)

    alterado = tamper(valid_token)
    for i in range(1, 6):
        status, data = http("GET", f"{c.api}/api/pagos", token=alterado)
        codes.append(status)
        say(f"[{i}/5] GET /api/pagos con JWT ALTERADO (rol cambiado a admin) -> {status} {data.get('error')}", "warn")

    status, data = c.login(ttl=1)
    if status == 200:
        time.sleep(2)
        status, data = http("GET", f"{c.api}/api/pagos/mios", token=data["access_token"])
        codes.append(status)
        say(f"GET /api/pagos/mios con JWT EXPIRADO -> {status} {data.get('error')}", "warn")

    for i in range(1, 4):
        status, data = http("GET", f"{c.api}/api/pagos", token=valid_token)
        codes.append(status)
        say(f"[{i}/3] GET /api/pagos con rol 'cliente' (requiere admin) -> {status} {data.get('error')}", "warn")

    status, _ = http("GET", f"{c.api}/api/pagos")
    codes.append(status)
    say(f"GET /api/pagos SIN token -> {status}", "warn")

    total = sum(1 for s in codes if s in (401, 403))
    say(f"Total de respuestas 401/403 generadas: {total} (umbral de la alerta: > 10 en 1 min)", "err")
    say("Espera ~20-40 s: debe llegar a Telegram 'Incidente de Seguridad' (FIRING).", "info")


def escenario_operativo(c: Cliente, valid_token: str, n: int = 20) -> None:
    say("=== ESCENARIO 3: INCIDENTE OPERATIVO (errores 500) ===", "err")
    for i in range(1, n + 1):
        status, data = http("GET", f"{c.api}/api/error", token=valid_token)
        say(f"[{i:02d}/{n}] GET /api/error -> {status} {data.get('error', '')}", "err")
        time.sleep(0.5)
    say(f"Generados {n} errores 500 (umbral de la alerta: > 5 en 1 min)", "err")
    say("Espera ~20-40 s: debe llegar a Telegram 'Incidente Operativo' (FIRING).", "info")


def escenario_latencia(c: Cliente, valid_token: str, n: int = 12) -> None:
    say("=== ESCENARIO EXTRA: DEGRADACIÓN (latencia p95 > 2 s) ===", "warn")
    with ThreadPoolExecutor(max_workers=4) as pool:
        for status, data in pool.map(lambda _: http("GET", f"{c.api}/api/lento", token=valid_token), range(n)):
            say(f"GET /api/lento -> {status} ({data.get('segundos')} s)", "warn")


def esperar_resolved(minutos: float = 3) -> None:
    say(f"Sin generar más errores durante {minutos} min para que Grafana marque RESOLVED...", "info")
    fin = time.time() + minutos * 60
    while time.time() < fin:
        restante = int(fin - time.time())
        print(f"\r   ...faltan {restante:3d} s (revisa Telegram: deben llegar los mensajes RESOLVED)", end="", flush=True)
        time.sleep(1)
    print()
    say("Listo. Toma las capturas de FIRING y RESOLVED en Telegram (con la hora visible).", "ok")


def main() -> None:
    load_env_file()
    p = argparse.ArgumentParser(description="Simulación de incidentes Fintech")
    p.add_argument("escenario", choices=["normal", "seguridad", "operativo", "latencia", "todo"])
    p.add_argument("--host", default="localhost", help="IP pública de la EC2 (o localhost)")
    p.add_argument("--auth-port", type=int, default=5000)
    p.add_argument("--api-port", type=int, default=5001)
    p.add_argument("--espera", type=float, default=3, help="minutos de espera para ver RESOLVED (modo todo)")
    a = p.parse_args()

    c = Cliente(a.host, a.auth_port, a.api_port)
    say(f"Objetivo: auth={c.auth}  api={c.api}")
    token = escenario_normal(c)

    if a.escenario == "seguridad":
        escenario_seguridad(c, token)
    elif a.escenario == "operativo":
        escenario_operativo(c, token)
    elif a.escenario == "latencia":
        escenario_latencia(c, token)
    elif a.escenario == "todo":
        escenario_seguridad(c, token)
        say("Pausa de 45 s antes del incidente operativo...", "info")
        time.sleep(45)
        escenario_operativo(c, token)
        esperar_resolved(a.espera)


if __name__ == "__main__":
    main()
