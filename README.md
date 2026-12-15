# ThreatGate — Web Application Firewall (Java CLI + Web API + React UI)

ThreatGate is a full-stack **Reverse-Proxy Web Application Firewall (WAF)** built with a **Core Java backend** (no Spring, Maven, Gradle, or Jackson), an **external MySQL 8.0 database** via plain **JDBC**, and a **Neon-Green Hacker Terminal React frontend** aligned with both the Java and Frontend syllabi.

```text
+---------------------------------------------------------------------------------------------------+
|                                   ThreatGate Full-Stack Architecture                              |
|                                                                                                   |
|   React 18 + Vite UI (frontend/)               Java CLI Console (backend/src/.../app/Main.java)   |
|    |-- Neon-Green Live CLI Landing Page         |-- Sign-In [1-3] (Admin/Viewer, Try Mode, Exit)  |
|    |-- Validated Registration + ToastContext    '-- Console [1-4]:                                 |
|    |-- Debounced Search, Pagination/Inf. Scroll     |-- [1] Single Request Check                   |
|    '-- GeoIP Lookup (https://ipwho.is/<ip>)         '-- [2] Try Mode 500  [3] Sign Out  [4] Exit  |
|            |  HTTP/JSON + Bearer JWT-style Token                     |                            |
|            v                                                         v                            |
|   WebApiServer (port 4000, pure JDK HttpServer) -------> ThreatGateFacade & Services              |
|                                                           |-- DetectionEngine (32 OWASP CRS Rules)|
|                                                           |-- BruteForceService (3 SlidingWindows)|
|                                                           |-- Producer-Consumer Threads + Sweeper |
|                                                           '-- 5 JDBC DAOs ---> MySQL 8.0 Database |
+---------------------------------------------------------------------------------------------------+
```

---

## Documentation Guides (5 Complete References)

| Guide | What It Covers |
| :--- | :--- |
| **[dbms-report.md](dbms-report.md)** · **[PDF Report](docs/ThreatGate_DBMS_Report.pdf)** | Full 24-page DBMS Project Report matching academic submission format: Chen-notation ER diagram, MySQL Workbench `DESCRIBE` grids, schema DDL, and 17 SQL Use Cases with real outputs |
| **[backend-flow.md](backend-flow.md)** | Full backend architecture, startup-to-shutdown flowcharts, WAF inspection pipeline, ER diagram, all **32 OWASP CRS rules**, slimmed CLI guide, 180-assertion tests, and viva Q&A |
| **[java-topics.md](java-topics.md)** | Every Core Java syllabus topic explained in simple words with syntax and ThreatGate code examples |
| **[frontend-flow.md](frontend-flow.md)** | Full React UI architecture, routing, Context API, `WebApiServer` API flow, page-by-page working, Jest tests, and Vercel/Netlify deployment |
| **[frontend-topics.md](frontend-topics.md)** | Every Frontend JS & React syllabus topic explained in simple words with syntax and ThreatGate code examples |

---

## Requirements & One-Time MySQL Setup

- **JDK 17+** (verified on JDK 26)
- **MySQL 8.0** running locally + `backend/lib/mysql-connector-j-*.jar`
- **Node.js 18+** (for the React frontend)

```bash
cp backend/db.properties.example backend/db.properties
```

Edit `backend/db.properties` with your `db.user` and `db.password`. On first launch, `SchemaInitializer` creates the `threatgate` database, all 5 tables (`orgs`, `users`, `rules`, `attack_logs`, `blocked_ips`), default accounts, and all **32 OWASP CRS rules** automatically. If MySQL is unreachable, the CLI prompts interactively for connection details (`host`, `port`, `db`, `user`, `password`) and saves them; if MySQL drops mid-run, the WAF **fails closed (`HTTP 503`)**.

---

## Quick Start

### 1. Java CLI Backend
```bash
./start-backend.sh        # or ./run.sh
```
- **Demo Accounts:** `admin@threatgate.dev` / `Admin123!` and `viewer@threatgate.dev` / `Viewer123!`
- **Try Mode:** Pick `[2] Try Mode` at Sign-In (or `[4]` inside the console) to dispatch **500 realistic requests** across 4 consumer threads into MySQL.

### 2. Full-Stack Web UI (Java Web API + React)
```bash
# Terminal 1: Start pure-Java WebApiServer on http://localhost:4000
./start-web.sh

# Terminal 2: Install & start React + Vite UI on http://localhost:5173
npm install --prefix frontend
npm run dev --prefix frontend
```

### 3. Automated Tests & Production Build
```bash
./test-backend.sh               # 180 Java assertions (63-payload matrix, DB, RBAC, threads, File I/O, signed tokens)
npm test --prefix frontend      # 7 Jest + React Testing Library suites (22 tests)
npm run build --prefix frontend # Vite production build (code-split chunks in frontend/dist/)
```

GitHub Actions CI (`.github/workflows/ci.yml`) runs `javac -Xlint:all -Werror`, Jest tests, and `vite build` on every push to `main`.

---

## Key Features Across Both Tiers

- **32 OWASP CRS Rules-as-Data:** Detects SQLi (including bare tautologies, MySQL `/*!...*/` versioned comments, `SLEEP()`/`UNION`), XSS (`<script>`, `onload=`, whitespace-obfuscated `javascript:`), Path Traversal (`../`, `..;/`, `%252e`, `%00`, `file://`), OS Command Injection, SSRF, SSTI/JNDI, CRLF splitting, RFI, and scanner User-Agents (`sqlmap`, `nikto`, `nuclei`).
- **Brute-Force & Rate-Limit Protection:** Three thread-safe sliding windows (login failures, request rate, repeat attack strikes) with automatic temporary bans and daemon expiry sweeping.
- **Interactive React Security Console:** Live neon-green Hacker CLI homepage, validated registration with 4-bar password strength meter, pure-SVG memoized charts, debounced search (`/` shortcut), dual Pagination / Infinite Scroll feed, Rules CRUD modal with Live Regex Sandbox, CSV/JSON DOM Blob exports, Blocked IPs jail + 3rd-party GeoIP lookup (`https://ipwho.is/<ip>`), `ErrorBoundary`, `404 NotFound`, stateless signed tokens, and Render/Vercel deployment configs.

---

## Repository Layout

```text
threatgate/
├── backend/                  # Core Java CLI (~7,630 LOC), WAF engine, JDBC DAOs, WebApiServer & 180-assertion tests
├── frontend/                 # React 18 + Vite UI, Tailwind CSS, Jest + RTL tests, Vercel/Netlify configs
├── .github/workflows/ci.yml  # GitHub Actions CI (Java -Xlint compile + Jest + Vite build)
├── docs/                     # Submission-ready ThreatGate_DBMS_Report.pdf & HTML source
├── schema/                   # schema.sql (shared MySQL table contract)
├── dbms-report.md            # Complete DBMS project report (ER diagram, schema & 17 SQL use cases)
├── backend-flow.md           # Backend full project flow, ER diagram & viva guide
├── java-topics.md            # Core Java syllabus topics explained simply + syntax
├── frontend-flow.md          # Frontend full project flow, architecture & deployment
├── frontend-topics.md        # Frontend JS & React syllabus topics explained simply + syntax
├── start-backend.sh · start-web.sh · test-backend.sh · run.sh
```
