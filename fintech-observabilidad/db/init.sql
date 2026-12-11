-- Esquema de la base de datos Fintech (PostgreSQL)
-- Se ejecuta automáticamente SOLO la primera vez que se crea el volumen de datos.
-- Para reiniciar la base desde cero: docker compose down -v && docker compose up -d

-- Usuarios del Servicio de Identidad.
-- Las contraseñas se guardan solo como hash. Las filas las crea auth-service
-- al arrancar, con las claves definidas en .env.
CREATE TABLE IF NOT EXISTS usuarios (
    id            SERIAL PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    password_hash TEXT         NOT NULL,
    rol           VARCHAR(20)  NOT NULL CHECK (rol IN ('admin', 'cliente')),
    nombre        VARCHAR(100),
    activo        BOOLEAN      NOT NULL DEFAULT TRUE,
    creado_en     TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- Auditoría de cada intento de login, exitoso o fallido (evidencia de fuerza bruta).
CREATE TABLE IF NOT EXISTS intentos_login (
    id        BIGSERIAL PRIMARY KEY,
    username  VARCHAR(50),
    ip        VARCHAR(45),
    exitoso   BOOLEAN     NOT NULL,
    motivo    VARCHAR(50),
    fecha     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_intentos_login_fecha ON intentos_login (fecha DESC);

-- Transacciones de la API de pagos.
CREATE TABLE IF NOT EXISTS pagos (
    id        VARCHAR(20)   PRIMARY KEY,
    usuario   VARCHAR(50)   NOT NULL,
    monto     NUMERIC(14,2) NOT NULL CHECK (monto > 0),
    moneda    CHAR(3)       NOT NULL DEFAULT 'COP',
    estado    VARCHAR(20)   NOT NULL DEFAULT 'aprobado',
    fecha     TIMESTAMPTZ   NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_pagos_usuario ON pagos (usuario);

-- Datos de ejemplo
INSERT INTO pagos (id, usuario, monto, moneda, estado) VALUES
    ('pay_001', 'cliente', 150000,  'COP', 'aprobado'),
    ('pay_002', 'cliente', 89900,   'COP', 'aprobado'),
    ('pay_003', 'otro',    1200000, 'COP', 'pendiente')
ON CONFLICT (id) DO NOTHING;
