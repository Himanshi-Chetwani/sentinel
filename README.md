# Sentinel: Threat Detection Service

A multi-tenant security event pipeline in Java 17, Spring Boot and Kafka. It accepts login and firewall events from customers through a JWT-secured API, flags events from known-bad IPs, and stores them in PostgreSQL. Detection rules and the analyst review API are still in progress.

Design: [`docs/DESIGN.pdf`](docs/DESIGN.pdf). Decisions and trade-offs: [`NOTES.md`](NOTES.md).

## Prerequisites

- Docker Desktop (running)
- JDK 17 (the Maven wrapper `./mvnw` is included)
- `openssl`, `curl` and Python 3 (preinstalled on macOS and most Linux)

## How it works

```
Customer sender (Postman or sample-data script)
   │  POST /api/v1/events   Authorization: Bearer <JWT>
   ▼
Security filter  ── bad token → 401,  wrong role → 403
   ▼
IngestController ── customer_id from the token (never the request)
   ▼
IngestService    ── validates each event on its own
   ├─ valid     → Kafka topic "events"            (keyed by customer)
   └─ invalid   → Kafka topic "events-quarantine" (raw event + reason)
   ▼
EventConsumer   ── reads "events", re-validates, flags known-bad IPs,
                   saves to PostgreSQL table "events"
   ▼
Detection rules (in progress): brute force and port scan
```

Every request is checked for a valid token first, then the role, then the body. A bad event never stops the rest of its batch.

## 1. Start everything: `scripts/start.sh`

```bash
scripts/start.sh
```

1. Checks Docker is running.
2. Creates `.env` from `.env.example` if it is missing (database settings; never committed).
3. Creates the JWT keys in `keys/` with `scripts/gen_keys.sh` if they are missing (git-ignored).
4. Starts Postgres, Kafka and the app with `docker compose up -d --build`.
5. Waits until the app answers on `http://localhost:8080`. A `401` from `/actuator/health` counts as ready: the app is up and rejecting requests without a token.

Stop everything with `docker compose down`. App logs: `docker compose logs -f app`.

**Note:** the app runs from a built image, so code or resource changes take effect only after a rebuild (`docker compose up -d --build`). A plain restart keeps the old image.

## 2. Check the security rules: `scripts/check_auth.sh`

```bash
scripts/check_auth.sh
```

Mints tokens with `TestTokenIssuer` and calls the running app with `curl`:

| Case | Token | Request | Expected |
| --- | --- | --- | --- |
| No token | none | `GET /actuator/health` | 401 |
| Valid token | `--customer acme --role ingest` | `GET /actuator/health` | 200 |
| Expired | `--expired` | `GET /actuator/health` | 401 |
| Tampered | valid token, one signature character changed | `GET /actuator/health` | 401 |
| Wrong issuer | `--iss http://evil` | `GET /actuator/health` | 401 |
| Wrong audience | `--aud other-api` | `GET /actuator/health` | 401 |
| Wrong signing key | `--private-key keys/other-private.pem` | `GET /actuator/health` | 401 |
| Wrong role | `--role analyst` | `POST /api/v1/events` | 403 |
| Right role | `--role ingest` | `POST /api/v1/events` | 200 |

## 3. Check ingest end to end: `scripts/check_ingest.sh`

```bash
scripts/check_ingest.sh
```

With the app and Kafka running, it:
- posts `normal.json` (expects 8 accepted, 0 quarantined) and `malformed.json` (expects 1 accepted, 5 quarantined)
- posts a batch with a top-level `customerId` and expects HTTP 400
- reads the new messages on the `events` topic and checks that all of them are keyed `acme`

It records topic offsets first, so earlier messages are not counted.

## 4. Store and flag events: what happens after Kafka

The consumer runs inside the app. For each message on `events` it:
1. parses the message and checks it has a customer ID
2. re-validates the event, so a message that did not come from ingest is still checked
3. sets `known_bad_ip` if the source IP is in `src/main/resources/bad-ips.json`
4. saves the row to the `events` table, with the customer ID from the message

Unreadable or invalid messages go to `events-quarantine` and do not stop the consumer. Database errors are not caught, so Kafka retries that message.

Check the stored rows (once Postgres is running):
```bash
docker compose exec postgres psql -U sentinel -d sentinel \
  -c "select source_ip, known_bad_ip, count(*) from events group by 1, 2 order by 3 desc;"
```
Sending `brute_force.json` should show `203.0.113.7` with `known_bad_ip = t`.

## 5. The same checks by hand

Get a token:

```bash
TOKEN=$(./mvnw -q exec:java -Dexec.classpathScope=test \
  -Dexec.mainClass=com.sentinel.sentinel.support.TestTokenIssuer \
  -Dexec.args="--customer acme --role ingest")
```

Other arguments: `--expired`, `--iss <issuer>`, `--aud <audience>`, `--sub <subject>`, `--private-key <path>`.

Call the app:

```bash
# No token -> 401
curl -i http://localhost:8080/actuator/health

# Valid token -> 200 {"status":"UP"}; a bad token -> 401
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:8080/actuator/health

# Send a batch with an ingest token -> 200 with accepted and quarantined counts
curl -i -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data @sample-data/normal.json \
  http://localhost:8080/api/v1/events

# Same request with an analyst token -> 403
```

For a `401`, the `WWW-Authenticate` response header says why (for example `Jwt expired`). In Postman, use the Authorization tab, type **Bearer Token**, and paste the token.

## 6. Tests

```bash
./mvnw test
```

Unit tests cover the token and customer rules, event validation, ingest, the consumer and the bad-IP list. Run a single class with `./mvnw test -Dtest=EventValidatorTest`.

Detection rule tests will be added with the brute-force and port-scan rules.

## 7. Inspect the database

The easiest way is IntelliJ's database tool or a client such as DBeaver, using host `localhost`, port `5432`, database `sentinel`, and the user and password from `.env`.

From the terminal:
```bash
docker compose exec postgres psql -U sentinel -d sentinel
```

Optional: a browser UI (pgAdmin) can be started from a separate file, `docker-compose.dev.yml`, which is not part of the submitted project:
```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d pgadmin
```

## HTTP status codes

| Code | Meaning | When sentinel returns it |
| --- | --- | --- |
| 200 OK | Request accepted | Valid token, allowed role, valid batch (accepted and quarantined counts in the body) |
| 400 Bad Request | Invalid request body | Malformed JSON, an empty batch, more than 1000 events, or an unknown top-level field (e.g. `customerId`) |
| 401 Unauthorized | Identity not proven | No token, or a token that is expired, tampered, signed with the wrong key, or has the wrong issuer or audience |
| 403 Forbidden | Identity proven, action not allowed | Valid token with the wrong role (e.g. `analyst` posting events) |
| 404 Not Found | Nothing at this address | Reserved for the alert endpoints: another customer's alert returns 404, so IDs cannot be probed |

Checks run in this order: token (401), role (403), request body (400), then the request is processed (200).

## Left out (see NOTES.md)

- Request body size is not limited before parsing; the event count and field lengths are.
- Detection windows are kept in memory, so they are lost on restart.
- Delivery is at-least-once, so duplicate rows are possible.
- Alert endpoints and the audit log are not built yet.