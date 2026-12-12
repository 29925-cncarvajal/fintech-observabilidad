# Fintech: sistema distribuido con identidad JWT y alertas automáticas

Servicio de Identidad propio con **JWT firmado RS256** que protege una **API de Transacciones**. Los usuarios, los intentos de login y los pagos se guardan en **PostgreSQL**. Las métricas se recolectan con **Prometheus**, se muestran en **Grafana** y los incidentes críticos llegan automáticamente a un **grupo de Telegram**. Todo corre con **Docker Compose en una instancia Amazon EC2**.

## Arquitectura

![Arquitectura](fintech-observabilidad/docs/arquitectura.png)

```mermaid
flowchart LR
    U[Cliente / script de simulación] -- "1. POST /auth/login" --> A[auth-service :5000<br/>emite JWT RS256]
    A -- "2. access_token (JWT)" --> U
    U -- "3. Authorization: Bearer JWT" --> T[transactions-api :5001<br/>valida firma, exp y rol]
    T -. "llave pública (una vez)" .-> A
    A -- "usuarios, intentos_login" --> DB[(PostgreSQL :5432<br/>solo interno)]
    T -- "pagos" --> DB
    P[(Prometheus :9090<br/>solo interno)] -- "scrape /metrics cada 5 s" --> A
    P -- "scrape /metrics cada 5 s" --> T
    G[Grafana :3000<br/>dashboard + alerting] -- consulta PromQL --> P
    G -- "FIRING / RESOLVED" --> TG[Bot de Telegram<br/>grupo SRE/SecOps]
```

| Componente | Puerto | Expuesto en el Security Group |
|---|---|---|
| auth-service (Flask + Gunicorn) | 5000 | Sí, solo para **tu IP** |
| transactions-api (Flask + Gunicorn) | 5001 | Sí, solo para **tu IP** |
| Grafana OSS 11 | 3000 | Sí, solo para **tu IP** |
| PostgreSQL 16 | 5432 | **No** (solo red interna de Docker) |
| Prometheus | 9090 | **No** (solo `127.0.0.1`, se accede por túnel SSH) |
| SSH | 22 | Solo desde **tu IP** |

## Servicio de Identidad (JWT)

| Endpoint | Descripción |
|---|---|
| `POST /auth/login` | `{"username","password"}` → JWT RS256 con claims `iss`, `aud`, `sub`, `role`, `iat`, `nbf`, `exp`, `jti`. Responde 401 si las credenciales son incorrectas. Acepta `ttl_seconds` opcional (1–3600) |
| `GET /auth/verify` | Valida `Authorization: Bearer <token>`. Con `?role=admin` también valida el rol (403) |
| `GET /auth/public-key` / `GET /.well-known/jwks.json` | Llave pública para validar la firma |

**API de Transacciones:** `GET /api/pagos` (solo admin), `GET /api/pagos/mios` y `POST /api/pagos` (admin y cliente), `GET /api/error` (500 simulado) y `GET /api/lento` (latencia de 2 a 3 s). Todas exigen el JWT:
- **401**: falta el token, la firma es inválida o está alterada, o el token expiró.
- **403**: el token es válido pero el rol no alcanza.
- El algoritmo está fijado en `RS256`, lo que evita ataques con `alg=none` o con confusión de algoritmo.

Usuarios de demo: `admin` (rol admin) y `cliente` (rol cliente). Sus contraseñas se definen en `.env`; al arrancar, auth-service las guarda en la base **solo como hash** (scrypt).

## Base de datos (PostgreSQL)

Corre como un contenedor más dentro de la EC2 (`postgres:16-alpine`). No se publica ningún puerto: solo la alcanzan auth-service y transactions-api por la red interna de Docker. El esquema está en `db/init.sql` y se crea automáticamente la primera vez.

| Tabla | Servicio | Contenido |
|---|---|---|
| `usuarios` | auth-service | usuario, hash de la contraseña, rol (`admin`/`cliente`), nombre, activo |
| `intentos_login` | auth-service | auditoría de cada login: usuario, IP, éxito o fallo, motivo, fecha (sirve de evidencia del ataque de fuerza bruta) |
| `pagos` | transactions-api | id, usuario, monto, moneda, estado, fecha |

- Las consultas usan parámetros (`%s`), no concatenación de texto, así que no hay inyección SQL.
- Si la base se cae, los servicios responden **503** y `/health` muestra `"database": "error"`. Cuando vuelve, se reconectan solos.
- Consultar la base desde la EC2:
  ```bash
  docker compose exec postgres psql -U fintech -d fintech -c "SELECT * FROM usuarios;"
  docker compose exec postgres psql -U fintech -d fintech -c "SELECT username, ip, exitoso, motivo, fecha FROM intentos_login ORDER BY fecha DESC LIMIT 20;"
  docker compose exec postgres psql -U fintech -d fintech -c "SELECT * FROM pagos ORDER BY fecha DESC;"
  ```
- Para borrar todos los datos y empezar de cero: `docker compose down -v && docker compose up -d`.

**Métricas** (`/metrics`, formato Prometheus): `http_requests_total{service,method,endpoint,status}`, `http_request_duration_seconds` (histograma), `auth_login_failures_total` y `auth_token_rejections_total{reason}`.

## Alertas en Grafana

| Alerta | Consulta PromQL | Umbral |
|---|---|---|
| **1. Incidente Operativo (500)** | `sum(increase(http_requests_total{service="transactions-api",status="500"}[1m]))` | > 5 en 1 min |
| 1b. Latencia p95 (extra) | `histogram_quantile(0.95, sum by (le)(rate(http_request_duration_seconds_bucket{service="transactions-api"}[1m])))` | > 2 s |
| **2. Incidente de Seguridad (401/403)** | `sum(increase(http_requests_total{status=~"401\|403"}[1m]))` | > 10 en 1 min |

Las **reglas** (`rules.yml`) y la **plantilla del mensaje** (`templates.yml`) se cargan automáticamente desde `grafana/provisioning/alerting/`. Se evalúan cada 10 s.

El **contact point de Telegram** y la **notification policy** se configuran a mano en la interfaz de Grafana (ver paso 4). En `grafana/referencia/` quedan como referencia los YAML equivalentes. No se provisionan porque Grafana 11.2 lee el Chat ID del `.env` como número y no arranca ("cannot unmarshal number into ... chatid of type string").

**Nota:** después de prender la EC2 o reiniciar los contenedores, corre la simulación una vez "de calentamiento" antes de tomar evidencias. Los contadores `http_requests_total{status="401"|"403"}` solo existen desde la primera respuesta con ese código. Si el primer ataque ocurre entero entre dos lecturas de Prometheus, `increase()` no cuenta lo que pasó antes de la primera lectura, y la Alerta 2 puede no dispararse en esa primera corrida.

El mensaje personalizado (`grafana/provisioning/alerting/templates.yml`) incluye el estado (FIRING/RESOLVED), el nombre del incidente, la severidad, el tipo, el servicio afectado, el valor alcanzado y el umbral, la descripción y la hora de inicio y fin.

---

## Guía de despliegue paso a paso

### 1. Crear el bot de Telegram
1. En Telegram, abre **@BotFather** y envía `/newbot`. Elige un nombre y un usuario que termine en `bot`. **Copia el token** (`123456789:ABC...`).
2. Crea un **grupo** (por ejemplo, "SRE Fintech") y agrega tu bot como miembro.
3. Escribe cualquier mensaje en el grupo, por ejemplo `/start@TuBot`.
4. En el navegador, abre `https://api.telegram.org/bot<TOKEN>/getUpdates` y busca `"chat":{"id":-100...`. Ese número (**negativo**) es el **Chat ID**.
   - Si sale `"result":[]`, envía otro mensaje al grupo y recarga la página. Si sigue vacío, en @BotFather ejecuta `/setprivacy`, elige **Disable** y vuelve a agregar el bot.

### 2. Crear la instancia EC2
1. En la consola de AWS ve a **EC2 → Launch instance**.
   - **AMI:** Ubuntu Server 24.04 LTS.
   - **Tipo:** `t3.small` (2 GB). `t3.micro` funciona gracias al swap que crea el script, pero va más lento.
   - **Key pair:** crea uno y descarga el `.pem`.
   - **Almacenamiento:** 16 GB gp3.
2. **Security Group**, reglas de entrada:

   | Tipo | Puerto | Origen |
   |---|---|---|
   | SSH | 22 | My IP |
   | Custom TCP | 3000 | My IP |
   | Custom TCP | 5000 | My IP |
   | Custom TCP | 5001 | My IP |

   No abras los puertos 9090 (Prometheus) ni 5432 (PostgreSQL). Si cambias de red (por ejemplo, el día de la defensa en la universidad), vuelve a elegir "My IP" en estas reglas.
3. Lanza la instancia y copia su **IP pública**.

### 3. Desplegar
```bash
ssh -i mi-llave.pem ubuntu@<IP_PUBLICA>
git clone https://github.com/<tu-usuario>/<tu-repo>.git fintech && cd fintech
bash scripts/setup-ec2.sh      # instala Docker y crea .env; la primera vez se detiene
nano .env                      # pon las claves (incluida POSTGRES_PASSWORD), TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID
bash scripts/setup-ec2.sh      # genera las llaves RSA y levanta los 5 contenedores
```
Para verificar: `curl http://localhost:5000/health` y `curl http://localhost:5001/health`. Ambos deben responder `"database": "ok"`. Grafana queda en `http://<IP_PUBLICA>:3000`.

Para ver Prometheus sin exponerlo: `ssh -i mi-llave.pem -L 9090:localhost:9090 ubuntu@<IP>` y abre `http://localhost:9090/targets` (los dos servicios deben aparecer **UP**).

### 4. Revisar Grafana
1. Entra con `GRAFANA_ADMIN_USER` y `GRAFANA_ADMIN_PASSWORD`.
2. **Dashboards → Fintech → "Fintech - Identidad y Transacciones"** muestra la tasa de peticiones, los errores 401/403, los errores 500 y la latencia p50/p95/p99.
3. **Alerting → Contact points → + Add contact point**:
   - Name: `telegram-sre`; Integration: **Telegram**; BOT API Token y Chat ID (con el `-`).
   - *Optional Telegram settings → Edit Message*: elige la plantilla `telegram.incidente`.
   - Parse Mode: **HTML**.
   - **Test** (debe llegar el mensaje al grupo, 📸 captura) y luego **Save contact point**.
4. **Alerting → Notification policies → Default policy → ⋯ → Edit**:
   - Contact point: `telegram-sre`.
   - Timing options: Group wait `5s`, Group interval `30s`, Repeat interval `1h` (📸 captura).
5. **Alerting → Alert rules** muestra las 3 reglas en estado *Normal* (📸 captura).

### 5. Simular los incidentes
Desde tu PC (Python 3, sin librerías extra) o desde la propia EC2:
```bash
# Define las mismas contraseñas que pusiste en .env de la EC2 (o copia ese .env a la raíz del repo local)
export DEMO_CLIENT_PASSWORD='...'  DEMO_ADMIN_PASSWORD='...'     # Windows PowerShell: $env:DEMO_CLIENT_PASSWORD='...'
python3 scripts/simulate.py --host <IP_PUBLICA> todo
```
El modo `todo` hace lo siguiente:
1. **Flujo normal:** login, JWT, `/auth/verify`, `GET /api/pagos/mios` (200) y `POST /api/pagos` (201).
2. **Seguridad:** 15 logins con clave incorrecta, 5 llamadas con JWT alterado, 1 con JWT expirado, 3 con rol insuficiente (403) y 1 sin token. Son 25 respuestas 401/403, lo que dispara la **Alerta 2** (FIRING).
3. **Operativo:** 20 llamadas a `/api/error` (500), lo que dispara la **Alerta 1** (FIRING).
4. **Recuperación:** espera 3 minutos sin errores y llegan los mensajes **RESOLVED** de ambas alertas.

Escenarios sueltos: `normal`, `seguridad`, `operativo` y `latencia`.

### 6. Evidencias para el informe (checklist)
- [ ] Instancia EC2 corriendo y reglas del Security Group
- [ ] `docker compose ps` con los 5 contenedores *Up* (incluido `postgres` como *healthy*)
- [ ] Consulta a la base: tablas `usuarios` (contraseñas en hash), `pagos` y `intentos_login` con los intentos fallidos del ataque
- [ ] Prometheus `/targets` en UP
- [ ] Dashboard de Grafana con datos durante la simulación
- [ ] Contact point de Telegram con el Test recibido
- [ ] Reglas de alerta (consulta y umbral) y notification policy
- [ ] Telegram: **FIRING** y **RESOLVED** de la Alerta 2 (seguridad) con hora visible
- [ ] Telegram: **FIRING** y **RESOLVED** de la Alerta 1 (operativa) con hora visible
- [ ] Salida del script de simulación en la terminal

## Seguridad del repositorio
- Los secretos (token de Telegram, contraseñas de usuarios y de PostgreSQL, llaves RSA) viven solo en `.env` y `keys/`, que están en `.gitignore`.
- `.env.example` documenta las variables con valores ficticios.
- Antes de cada push conviene revisar con `git status`. Si `.env` o `keys/` aparecen, **no hagas commit**.

## Estructura
```
├── auth-service/            # Servicio de Identidad (Flask, JWT RS256)
├── transactions-api/        # API protegida (Flask)
├── db/init.sql              # esquema de PostgreSQL (usuarios, intentos_login, pagos)
├── prometheus/prometheus.yml
├── grafana/provisioning/    # datasource, dashboard, contact point, plantilla, política y reglas
├── scripts/
│   ├── simulate.py          # simulación de los 3 escenarios
│   ├── setup-ec2.sh         # instala Docker y levanta el stack
│   └── generate-keys.sh     # par de llaves RSA para firmar JWT
├── docs/arquitectura.png
├── docker-compose.yml
└── .env.example
```

## Comandos útiles
```bash
docker compose logs -f grafana          # ver si hay errores enviando a Telegram
docker compose logs -f transactions-api
docker compose exec postgres psql -U fintech -d fintech   # consola SQL
docker compose restart grafana          # después de cambiar .env
docker compose down                     # apagar (apaga también la EC2 para no gastar créditos)
```
