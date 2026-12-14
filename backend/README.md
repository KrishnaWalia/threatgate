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
| `test` | `ThreatGateTestRunner` (190 assertions) |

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
./test-backend.sh      # 190 assertions
```

The tests create and drop their own databases (`threatgate_test_main`, `_reload`, `_try`, `_down`), so your real `threatgate` data is never touched.

## Database Explorer (menu 7)

1. Overview of all tables, or list `orgs`, `users`, `rules`, `attack_logs`, `blocked_ips`
2. Export the whole database to CSV
3. Import rules from CSV into MySQL (duplicates skipped)
4. Import rules from a token file parsed with `StreamTokenizer`
5. Write and read a binary audit snapshot (`FileOutputStream` / `FileInputStream`)
6. Backup any file byte by byte

Options 3 to 6 and the CSV export are admin-only (`UnauthorizedRoleException` for viewers).

## What the tests cover

- 63-request payload matrix: SQLi, XSS, path traversal, RCE, SSRF, SSTI, CRLF, scanner user agents, encoding evasion, plus 25 benign requests that must stay allowed
- Authentication, RBAC, input validation and edge cases (blank input, bad regex, weight 0 or 101, unknown ids, 30 KB padded payloads)
- JDBC DAOs and persistence across restarts, fail-closed `503` when MySQL is unreachable
- Brute-force windows, IP block expiry, Stream API analytics, generics
- Multithreaded producer-consumer pipeline, 8-thread stress test, all 6 `Thread.State` values
- CSV, binary snapshot, byte copy and `StreamTokenizer` imports into MySQL, web API login, RBAC and inspection
