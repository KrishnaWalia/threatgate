# ThreatGate — Java Web Application Firewall (CLI + Web API + React UI)

ThreatGate inspects HTTP requests with **32 OWASP Core Rule Set (CRS) rules** stored as data, blocks **SQL injection, XSS, path traversal, RCE/SSRF/SSTI/CRLF payloads and brute-force attacks**, and saves every decision into an **external MySQL 8.0 database** through plain **JDBC**. It is built with **Core Java only** (no Spring, Maven, Gradle or Jackson) and a React frontend.

```text
 React UI (frontend/)  --HTTP/JSON-->  WebApiServer (port 4000) --+
                                                                   |--> ThreatGateFacade --> Services --> JDBC DAOs --> MySQL 8.0
 Java CLI (Main.java)  -------------------------------------------+                        |
                                                                                            +--> File I/O (CSV, StreamTokenizer, binary snapshot)
```

## Requirements

- JDK 17+ (verified on JDK 26)
- MySQL 8.0 running locally
- `backend/lib/mysql-connector-j-*.jar` (MySQL JDBC driver; gitignored, keep it in that folder)
- Node 18+ (only for the React frontend)

## One-time MySQL setup

```bash
cp backend/db.properties.example backend/db.properties
```

Edit `backend/db.properties` and set `db.user` / `db.password`. The database `threatgate` and its 5 tables (`orgs`, `users`, `rules`, `attack_logs`, `blocked_ips`) are created automatically on first start. If MySQL cannot be reached, the CLI asks for host, port, database, user and password and saves them for you.

## Run

```bash
./start-backend.sh      # interactive CLI
./start-web.sh          # Java web API on http://localhost:4000 (for the React UI)
npm install --prefix frontend
npm run dev --prefix frontend
./test-backend.sh       # 188 automated assertions against throw-away MySQL test databases
npm test --prefix frontend
```

Demo accounts: `admin@threatgate.dev` / `Admin123!` and `viewer@threatgate.dev` / `Viewer123!`.

## CLI menus

| Sign-In | Main Console |
| :--- | :--- |
| 1 Sign In | 1 Dashboard · 2 Live Feed · 3 Inspect Request |
| 2 Try Mode (500 demo requests saved to MySQL) | 4 Try Mode · 5 Detection Rules · 6 Blocked IPs |
| 3 Register viewer | 7 Database Explorer (list tables, CSV export, CSV/token-file import, binary snapshot, byte backup) |
| 4 Exit | 8 Sign Out · 9 Save and Exit |

## Syllabus coverage (backend)

OOP (inheritance, interfaces, abstraction), exceptions (custom checked exceptions, multi-catch, try-with-resources), collections (`List`, `Map`, `Deque`, `Set`, `Comparator`), generics (`GenericStore<T, ID>`, bounded wildcards), multithreading (`Thread`, `Runnable`, `synchronized`, `wait()/notifyAll()` producer-consumer, daemon sweeper), JDBC (`DriverManager`, `PreparedStatement`, `ResultSet`, DAOs), lambdas and Stream API, file handling (`FileReader/Writer`, `FileInputStream/OutputStream`, `StreamTokenizer`, CSV). See [explanation.md](explanation.md) for the full viva guide with flowcharts and the ER diagram.

## Repository layout

```text
threatgate/
├── backend/        Java CLI + WebApiServer (src/com/threatgate/{app,model,exception,db,service,server,test})
├── frontend/       React + Vite UI (Jest + React Testing Library tests)
├── schema/         schema.sql (shared data contract)
├── explanation.md  Viva guide: flow, diagrams, every Java topic used
├── start-backend.sh · start-web.sh · test-backend.sh · run.sh
```
