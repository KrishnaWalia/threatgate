# ThreatGate Java Backend

Core Java backend for **ThreatGate**: an interactive CLI (`com.threatgate.app.Main`) and a pure-JDK HTTP bridge (`com.threatgate.server.WebApiServer`) for the React frontend. All data lives in **MySQL 8.0** accessed through JDBC. There is no embedded database and no offline mode: if MySQL is down the CLI asks for connection details and the WAF fails closed (HTTP `503`).

## Packages

| Package | Purpose |
| :--- | :--- |
| `app` | `Main` interactive console |
| `model` | Entities (`User`, `DetectionRule`, `AttackLog`, `BlockedIp`, ...), `GenericStore<T, ID>`, `CsvCodec` |
| `exception` | Custom checked exceptions (`AuthenticationException`, `UnauthorizedRoleException`, `DatabaseException`, ...) |
| `db` | `DatabaseConfig`, `DatabaseConnection`, `SchemaInitializer`, 5 JDBC DAOs, `RowMapper` / `StatementBinder` functional interfaces |
| `service` | `DetectionEngine`, `RuleService` (32 CRS rules), `BruteForceService`, `AttackLogService`, `DashboardService`, producer-consumer threads, `FilePersistenceService`, `ThreatGateFacade` |
| `server` | `WebApiServer`, `JsonCodec` (stateless signed-token HTTP bridge for the React UI) |
| `test` | `ThreatGateTestRunner` (180 assertions) |

## Configure MySQL

```bash
cp db.properties.example db.properties
```

Set `db.user` and `db.password`. The JDBC driver jar `lib/mysql-connector-j-*.jar` must exist. The `threatgate` database and tables are created automatically.

## Run

From the repository root:

```bash
./start-backend.sh     # CLI
./start-web.sh         # web API on port 4000
./test-backend.sh      # 180 assertions
```

The tests create and drop their own databases (`threatgate_test_main`, `_reload`, `_try`, `_down`), so your real `threatgate` data is never touched.

## Slimmed CLI Menus (`Main.java`)

- **Sign-In `[1-3]`:** `[1]` Sign In (Admin / Viewer), `[2]` Try Mode Start (500 demo requests), `[3]` Exit
- **Main Console `[1-4]`:** `[1]` Single Request Check, `[2]` Try Mode Start (500 demo requests), `[3]` Sign Out, `[4]` Exit

All admin rules/IP-management, analytics dashboards, and React SPA endpoints remain available via `WebApiServer` (`./start-web.sh`).

## What the tests cover

- 63-request payload matrix: SQLi, XSS, path traversal, RCE, SSRF, SSTI, CRLF, scanner user agents, encoding evasion, plus 25 benign requests that must stay allowed
- Authentication, RBAC, input validation and edge cases (blank input, bad regex, weight 0 or 101, unknown ids, 30 KB padded payloads)
- JDBC DAOs and persistence across restarts, fail-closed `503` when MySQL is unreachable
- Brute-force windows, IP block expiry, Stream API analytics, generics
- Multithreaded producer-consumer pipeline, 8-thread stress test, all 6 `Thread.State` values
- Rule CSV round-trip, binary snapshot, byte copy, `StreamTokenizer` parsing, and WebApiServer login/RBAC/inspect/stateless-token tests
