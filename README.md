# JWT Authentication System

A dependency-free Go HTTP API demonstrating secure JWT authentication, role-based access control, and persistent refresh-token sessions.

## Features

- Account registration and login with salted PBKDF2-HMAC-SHA256 password hashes (120,000 iterations)
- Short-lived HS256 access tokens and seven-day refresh tokens
- Refresh-token rotation: each refresh invalidates the previous token
- Logout revokes the supplied refresh session
- Bearer-token middleware and user/admin authorization
- JSON-file persistence with restrictive file permissions and atomic replacement
- Request-size limits, basic IP rate limiting, security headers, and strict JSON decoding
- Health endpoint and automated tests

> This is a compact starter service. For high-volume or multi-instance production deployments, move persistence to PostgreSQL, use a shared rate limiter, add structured audit logging and monitoring, and terminate TLS at a trusted reverse proxy.

## Requirements

- Go 1.23.4 or newer

## Run locally

Generate two independent secrets (each at least 32 characters):

```bash
export JWT_ACCESS_SECRET="$(openssl rand -hex 32)"
export JWT_REFRESH_SECRET="$(openssl rand -hex 32)"
export DATA_FILE="./data/auth.json"
go test ./...
go run .
```

The API listens on `:8080` by default. Set `ADDR` to change the listen address.

### Optional administrator bootstrap

Set all three variables before the first startup:

```bash
export ADMIN_USERNAME="admin"
export ADMIN_EMAIL="admin@example.com"
export ADMIN_PASSWORD="use-a-long-unique-password"
```

The service creates an administrator only when no administrator already exists. There are no default credentials. Remove these variables after bootstrap.

## API

All request and response bodies use JSON.

| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | No | Health check |
| POST | `/api/v1/auth/register` | No | Create a user account |
| POST | `/api/v1/auth/login` | No | Sign in |
| POST | `/api/v1/auth/refresh` | No | Rotate refresh token |
| POST | `/api/v1/auth/logout` | Bearer | Revoke refresh session |
| GET | `/api/v1/auth/me` | Bearer | Current user |
| GET | `/api/v1/general` | Bearer | Example protected route |
| GET | `/api/v1/admin` | Admin | Example administrator route |

### Register

```http
POST /api/v1/auth/register
Content-Type: application/json

{"username":"dennis","email":"dennis@example.com","password":"a-long-unique-password"}
```

### Login

```http
POST /api/v1/auth/login
Content-Type: application/json

{"username":"dennis","password":"a-long-unique-password"}
```

Login accepts either username or email in the `username` field. The response contains `access_token`, `refresh_token`, `token_type`, and `expires_in`.

### Call a protected route

```http
GET /api/v1/auth/me
Authorization: Bearer YOUR_ACCESS_TOKEN
```

### Refresh

```http
POST /api/v1/auth/refresh
Content-Type: application/json

{"refresh_token":"YOUR_CURRENT_REFRESH_TOKEN"}
```

Store the newly returned refresh token and discard the old one. Reusing a rotated token is rejected.

### Logout

```http
POST /api/v1/auth/logout
Authorization: Bearer YOUR_ACCESS_TOKEN
Content-Type: application/json

{"refresh_token":"YOUR_CURRENT_REFRESH_TOKEN"}
```

Logout revokes refresh capability. Existing access tokens remain valid until their short expiry (up to 15 minutes).

## Configuration

| Variable | Required | Default | Description |
|---|---:|---|---|
| `JWT_ACCESS_SECRET` | Yes | — | HS256 access-token signing secret, 32+ characters |
| `JWT_REFRESH_SECRET` | Yes | — | Independent refresh-token signing secret, 32+ characters |
| `ADDR` | No | `:8080` | HTTP listen address |
| `DATA_FILE` | No | `data/auth.json` | Persistent JSON database path |
| `ADMIN_USERNAME` | No | — | Initial admin username |
| `ADMIN_EMAIL` | No | — | Initial admin email |
| `ADMIN_PASSWORD` | No | — | Initial admin password (10+ characters) |

Never commit real secrets or the generated data file. Use a durable mounted volume for `DATA_FILE` in containers.

## Security notes

- HS256 is deliberately restricted; the verifier rejects other JWT algorithms.
- Access and refresh tokens have separate signing keys and token types.
- Passwords are never stored in plaintext.
- Refresh tokens are stored as SHA-256 hashes, not raw bearer credentials.
- The JSON database is suitable for a single process on durable local storage, not concurrent multi-replica deployments.
- Configure HTTPS, backups, secret rotation, observability, and a persistent database before exposing this service to production traffic.
