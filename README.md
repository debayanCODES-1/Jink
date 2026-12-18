# Jink

Jink is a Go service for switching Redis entries between persistent and expiring storage without rewriting the value in the client. It checks each update against a version and records a signed history that an auditor can compare with the live cache.

For example, pin a configuration value during a rollout, give it a 60-second lifetime after the rollout, and verify that the same value survived the transition.

[Architecture, state machine and roadmap](ARCHITECTURE.md) · [HTTP demo](demo.ps1)

## Run locally

Use Go 1.26.2 or newer and Docker Compose v2. From the repository root in PowerShell, generate secrets **once** and start both services.

```powershell
if (!(Test-Path .env)) { go run . init | Set-Content -Encoding ascii .env }
docker compose up --build -d
./demo.ps1
```

The demo creates a unique key, changes it from static to dynamic, reads it and verifies both events against a saved checkpoint. Expect version 2 and Verified = True. If the service is still starting, wait for the health endpoint to return HTTP 204. Use `docker compose down` to stop while keeping the data volume.

On Linux or macOS, use `(umask 077 && set -C && go run . init > .env)` once, then run the same Compose command. To try the API in a shell using the generated file:

```sh
. ./.env
url=http://127.0.0.1:8080/v1
key=demo-$(date +%s)
curl -fsS -X PUT "$url/cache/$key" -H "Authorization: Bearer $JINK_WRITER" \
  -H 'Content-Type: application/json' -d '{"version":0,"mode":"static","value":"hello"}'
curl -fsS -X PATCH "$url/cache/$key" -H "Authorization: Bearer $JINK_WRITER" \
  -H 'Content-Type: application/json' -d '{"version":1,"mode":"dynamic","ttl_seconds":60}'
curl -fsS "$url/cache/$key" -H "Authorization: Bearer $JINK_READER"
curl -fsS "$url/audit/$key" -H "Authorization: Bearer $JINK_AUDITOR"
```

### Without Docker

Use a dedicated Redis instance. Set `REDIS_URL` (for example `redis://127.0.0.1:6379/0`) and export the four JINK secrets generated above. The executable reads process environment variables. Compose loads the file automatically.

```powershell
Get-Content .env | ForEach-Object {
    $name, $value = $_ -split '=', 2
    Set-Item -Path "Env:$name" -Value $value
}
$env:REDIS_URL = 'redis://127.0.0.1:6379/0'
go run .
```

The default listen address is `127.0.0.1:8080`. Override it with `JINK_ADDR`. Use a separate terminal for the demo.

## HTTP API

Send `Authorization: Bearer <token>` and JSON request bodies. Keys accept 1–96 ASCII letters, digits, dots, underscores and hyphens, excluding the path segments `.` and `..`. The request body limit is 64 KiB. Values are JSON strings.

| Method and path | Role | Behavior |
|---|---|---|
| GET /healthz | Public | Redis ping, 204 or 503 |
| GET /v1/cache/{key} | Reader or writer | Return value, mode, version and expiry in Unix milliseconds. Zero means persistent |
| PUT /v1/cache/{key} | Writer | Supply version, mode, value and optional TTL |
| PATCH /v1/cache/{key} | Writer | Supply version and mode, preserving the value |
| DELETE /v1/cache/{key} | Writer | Send `{"version":2}` to remove version 2 |
| GET /v1/audit/{key} | Auditor | Check all signatures and the live entry. Returns metadata without cached values |

Use `"mode":"static"` for a persistent entry. For `"mode":"dynamic"`, supply `ttl_seconds` from 1 to 2,592,000 (30 days). Use version 0 only for a new key. A cache miss returns HTTP 404 with the last version, including after deletion or expiry. Successful writes return the signed event.

Save the event's version and signature outside Redis. To detect rollback, pass both to the audit endpoint as `?version=2&signature=<64-hex-characters>`. The checkpoint can refer to any event still in the chain.

Invalid requests return 400, missing credentials 401, forbidden operations 403, stale versions or integrity failures 409, Redis failures 503 and a full per-key history 507. After a network timeout, read the current version before deciding whether to retry.

## Operating limits

- Use a private Redis deployment with no eviction, durable persistence, ACLs and backups. The Compose example publishes only the HTTP port on loopback. Use TLS termination before exposing HTTP externally and `rediss://` for remote Redis.
- Protect the generated file and keep the signing key across restarts. Role tokens are shared credentials. This version has no per-user identity, tenant isolation or key rotation.
- Redis holds plaintext values. HMAC-SHA256 protects integrity. Independent checkpoints are required to detect complete rollback. Automatic expiry leaves the signed deadline in history.
- Each key allows 10,000 events. Audit verification reads the full history. Bound the number of keys and request rates at your gateway. Test backup recovery before relying on the service.

See [Redis security guidance](https://redis.io/docs/latest/operate/oss_and_stack/management/security/) and [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).

## Development

```sh
go vet ./...
JINK_TEST_REDIS_URL=redis://127.0.0.1:6379/15 go test -count=1 -v ./...
```

Use an isolated test database. Without the test URL only request validation and permission tests run. CI also runs the race detector and a Compose smoke test.
