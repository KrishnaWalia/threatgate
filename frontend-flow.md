# ThreatGate Frontend — Full Project Flow & Working

> **Stack:** React 18 · React Router v6 · Context API · Axios + `fetch` · Tailwind CSS · Vite · Jest + React Testing Library  
> **Backend API Bridge:** `WebApiServer.java` on `http://localhost:4000` (pure Core Java `HttpServer` connected to MySQL 8.0)

---

## 1. High-Level Frontend Architecture

ThreatGate's frontend is a **Single-Page Application (SPA)** styled in a **Neon-Green Hacker Terminal** theme (`#030806` obsidian background, `#00FF66` neon green, `#00E5FF` cyan, `#FF2E54` crimson). It talks directly to the Java `WebApiServer` REST API over HTTP/JSON and also integrates a third-party GeoIP API (`https://ipwho.is/<ip>`) for live IP threat intelligence.

```mermaid
flowchart LR
    Browser["User Browser (http://localhost:5173)"] --> Router["App.jsx (React Router + React.lazy + Suspense)"]
    Router --> Landing["Landing.jsx (Public Live CLI & Blocked IP Jail)"]
    Router --> Login["Login.jsx (Sign In + Validated Registration)"]
    Router --> Guard["ProtectedRoute (AuthContext)"]
    Guard --> Dash["Dashboard.jsx (Stats, Pure-SVG Charts, LiveFeed)"]
    Guard --> Inspect["Inspect.jsx (Interactive WAF Tester)"]
    Guard --> Rules["Rules.jsx (32 CRS Rules + Admin CRUD Modal)"]
    Guard --> Blocked["BlockedIps.jsx (Admin IP Jail + GeoIP Modal)"]

    Dash --> Http["api/http.js (Axios + Bearer Interceptor)"]
    Inspect --> Http
    Rules --> Http
    Blocked --> Http
    Login --> Http
    Landing --> Http
    Http --> JavaAPI["WebApiServer.java (http://localhost:4000)"]
    JavaAPI --> MySQL["MySQL 8.0 Database"]

    Blocked --> GeoModal["IpIntelModal.jsx (fetch + AbortController)"]
    GeoModal --> IpWho["https://ipwho.is/<ip> (3rd-Party REST API)"]
```

---

## 2. Entry Point & Provider Tree (`main.jsx` → `App.jsx`)

1. **`frontend/src/main.jsx`** mounts `<App />` into `#root` inside `React.StrictMode` and loads `src/styles/index.css`.
2. **`frontend/src/App.jsx`** wraps the app in two global Context providers:
   - `<ToastProvider>` (`src/context/ToastContext.jsx`): manages a floating queue of success/error/info toast notifications with auto-dismiss timers.
   - `<AuthProvider>` (`src/context/AuthContext.jsx`): restores `token` and `user` from `localStorage` (`tg_token`, `tg_user`), exposes `login()`, `register()`, `logout()`, and `isAdmin`.
3. **Code Splitting (`React.lazy` + `<Suspense>`) & Crash Protection (`ErrorBoundary`):** Every page (`Landing`, `Login`, `Dashboard`, `Inspect`, `Rules`, `BlockedIps`, `NotFound`) is lazy-loaded so Vite splits each route into its own chunk, wrapped inside `<ErrorBoundary>` (`src/components/ui/ErrorBoundary.jsx`) for graceful render crash recovery.
4. **Route Protection (`ProtectedRoute`) & 404 Fallback:**
   - Unauthenticated users visiting `/dashboard`, `/inspect`, `/rules`, or `/blocked-ips` are redirected to `/login`.
   - Non-admin (`viewer`) users visiting `/blocked-ips` are redirected to `/dashboard` (matching backend RBAC `HTTP 403`).
   - Unknown routes render `NotFound.jsx` (`HTTP 404 // ROUTE_NOT_FOUND`).

---

## 3. API Layer & Authentication Flow (`src/api/http.js`)

```mermaid
sequenceDiagram
    participant U as User (Login.jsx)
    participant A as AuthContext
    participant H as Axios (api/http.js)
    participant J as WebApiServer (:4000)

    U->>A: login(email, password)
    A->>H: POST /api/auth/login
    H->>J: JSON { email, password }
    J-->>H: 200 OK { token, user: { id, email, role, orgId } }
    H-->>A: Store tg_token & tg_user in localStorage
    Note over H: Request interceptor attaches Authorization: Bearer <token>
    Note over H: Response interceptor clears token on 401 & redirects to /login
```

- **Base URL & Timeout (`src/config/env.js`, `src/api/http.js`):** Reads `VITE_API_URL` (defaults to `http://localhost:4000`) with a `30s` Axios timeout. Isolated in its own module so Jest can swap in `src/config/env.jest.js` without choking on Vite's `import.meta.env`.
- **Stateless Bearer Token:** `WebApiServer` issues SHA-256 signed tokens so browser sessions survive backend restarts. The Axios request interceptor reads `localStorage.getItem('threatgate_token')` and attaches `Authorization: Bearer <token>`.
- **Session Expiry Handling:** If any endpoint returns `401 Unauthorized`, the response interceptor clears `tg_token` and `tg_user` and redirects to `/login`.

---

## 4. Page-by-Page Working & Data Flow

### 4.1 `Landing.jsx` (`/`) — Public Live Hacker CLI & Blocked IP Jail
- **Live Interactive Terminal:** Styled like a neon-green CLI (`threatgate@waf:~$`) where visitors can run simulated inspection commands (`inspect`, `sqlmap`, `xss`, `lfi`, `status`, `clear`) or click preset attack buttons.
- **Public Summary Feed:** Fetches `/api/public/landing` to display live total requests, blocked count, active IP jail entries, and recent intercepted requests without requiring login.

### 4.2 `Login.jsx` (`/login`) — Sign In & Validated Registration
- **Tabs (`Tabs.jsx`):** Switches cleanly between **Sign In** and **Register Viewer**.
- **One-Click Demo Credentials:** Quick-fill buttons for `admin@threatgate.dev` / `Admin123!` and `viewer@threatgate.dev` / `Viewer123!`.
- **Registration Validation (`src/utils/validation.js`):**
  - Validates email format, password rules (length ≥ 8, uppercase, lowercase, digit, symbol), and confirm-password match.
  - Renders a live **4-bar Password Strength Meter** (`Weak` → `Fair` → `Good` → `Strong`).
  - Displays field-level errors on blur/submit and triggers a `ToastContext` notification on success.

### 4.3 `Dashboard.jsx` (`/dashboard`) — Analytics & Live Traffic Feed
- **Stats, Non-Overlapping Polling (`10s`) & Audit Export:** Calls `GET /api/dashboard/stats` and `GET /api/dashboard/logs` sequentially (preventing overlapping cloud requests) with loading states, error banner, **Retry** button, and one-click **Export CSV / Export JSON** (`src/utils/exportData.js`).
- **Memoized Pure-SVG Visualizations (no heavy chart libraries):**
  - `StatCard.jsx` (`React.memo`): Total Requests, Blocked, Allowed, Active Blocked IPs.
  - `CategoryChart.jsx` (`React.memo`): Pure-SVG horizontal bar breakdown (`sqli`, `xss`, `path_traversal`, `brute_force`, `none`).
  - `TimelineChart.jsx` (`React.memo`): Pure-SVG dual-series timeline (`allowed` vs `blocked`).
- **Live Request Feed (`LiveFeed.jsx`):**
  - **Keyboard shortcut:** Pressing `/` focuses the search input directly via `useRef` + DOM event listener.
  - **Debounced Search (`useDebounce.js`, 300 ms):** Filters by IP, path, or method without firing excessive updates on every keystroke.
  - **Filters & Sort:** Filter by category (`all`, `sqli`, `xss`, `path_traversal`, `brute_force`, `none`), filter by action (`all`, `allowed`, `blocked`), and sort by newest/risk score.
  - **Dual View Mode:** Toggle between **Pagination** (`Prev` / `Page X of Y` / `Next`) and **Infinite Scroll** (loads incremental batches as you scroll).

### 4.4 `Inspect.jsx` (`/inspect`) — Live HTTP Request WAF Tester
- Lets admins/viewers craft an HTTP request (`ip_address`, `method`, `path`, `body`, `user_agent`, `referer`, `cookie`, and optional `login_status`) or load one-click attack presets (SQLi, XSS, LFI, RCE, Benign).
- Submits `POST /api/waf/inspect` and displays the live WAF verdict (`BLOCKED 403` vs `ALLOWED 200`), risk score (`0–100`), matched category, and exact reason.
- Also provides a **Try Mode (500 Requests)** trigger (`POST /api/waf/try-mode`) to populate realistic demo traffic straight into MySQL.

### 4.5 `Rules.jsx` (`/rules`) — OWASP CRS Rules Engine & Admin CRUD
- Loads all 32 OWASP CRS rules from `GET /api/dashboard/rules`.
- Supports **debounced search**, **category tabs** (`All`, `SQLi`, `XSS`, `Path Traversal`, `Other`), and **sorting** by weight/ID.
- **Admin CRUD Workflow:**
  - Toggle rule **Active ON/OFF** or adjust **Weight (`1–100`)** inline (`PATCH /api/dashboard/rules/:id`).
  - **Add Custom Rule Modal (`Modal.jsx`) + Live Regex Sandbox:** Validates category, Java regex pattern, weight, and description (`POST /api/dashboard/rules`), with a live sample payload tester showing instant `MATCHES` / `NO MATCH` / `INVALID REGEX` feedback.
  - **Delete Rule (`DELETE /api/dashboard/rules/:id`):** Removes custom rules with confirmation toast feedback.

### 4.6 `BlockedIps.jsx` (`/blocked-ips`) — Admin IP Jail & 3rd-Party GeoIP Lookup
- Protected for `admin` role only with non-overlapping `10s` polling, automatic transient retry, and **Export CSV**.
- **Manual Block Modal (`Modal.jsx`):** Admin can block any IP (`POST /api/dashboard/blocked-ips`) with reason and duration (minutes or permanent).
- **Unblock Action:** Removes a block (`DELETE /api/dashboard/blocked-ips/:id`) and refreshes the active jail table.
- **3rd-Party GeoIP Intelligence (`IpIntelModal.jsx`):** Clicking **Inspect IP** opens a modal that calls `https://ipwho.is/<ip>` using native `fetch()` + `AbortController` (aborts cleanly if the user closes the modal mid-request) to display ISP, ASN, country, city, and coordinates.

---

## 5. Folder Structure (`frontend/`)

```text
frontend/
├── .env.example                 # VITE_API_BASE_URL template
├── vercel.json                  # SPA rewrite rules for Vercel deployment
├── netlify.toml                 # Build + SPA fallback rules for Netlify
├── public/_redirects            # Netlify fallback redirect
├── vite.config.js               # Vite config + manualChunks code splitting
├── jest.config.cjs              # Jest + jsdom + env.jest.js module mapper
├── babel.config.cjs             # Babel JSX/ESM transform for Jest
└── src/
    ├── main.jsx                 # ReactDOM root mount
    ├── App.jsx                  # Router, Suspense, lazy routes, ProtectedRoute
    ├── config/
    │   ├── env.js               # Reads import.meta.env.VITE_API_BASE_URL
    │   └── env.jest.js          # Jest-safe fallback env config
    ├── api/http.js              # Axios instance + Bearer & 401 interceptors
    ├── context/
    │   ├── AuthContext.jsx      # User session, login, register, logout, isAdmin
    │   └── ToastContext.jsx     # Global toast notification stack
    ├── hooks/useDebounce.js     # Generic 300ms debounce hook
    ├── utils/
    │   ├── validation.js        # Email, password, rule & IP validators + strength meter
    │   └── exportData.js        # Pure-JS RFC-4180 CSV & JSON DOM Blob export helpers
    ├── components/
    │   ├── Sidebar.jsx          # Navigation layout + active links + role/API badge
    │   ├── StatCard.jsx         # Memoized KPI card
    │   ├── CategoryChart.jsx    # Memoized pure-SVG bar chart
    │   ├── TimelineChart.jsx    # Memoized pure-SVG dual-line timeline
    │   ├── LiveFeed.jsx         # Search, filter, sort, pagination & infinite scroll
    │   └── ui/
    │       ├── ErrorBoundary.jsx# Render crash containment + reset recovery
    │       ├── Modal.jsx        # Accessible Escape-key + scroll-lock modal
    │       ├── Tabs.jsx         # Reusable tab switcher
    │       ├── LoadingState.jsx # Spinner + error retry UI
    │       └── IpIntelModal.jsx # 3rd-party GeoIP lookup (fetch + AbortController)
    ├── pages/
    │   ├── Landing.jsx
    │   ├── Login.jsx
    │   ├── Dashboard.jsx
    │   ├── Inspect.jsx
    │   ├── Rules.jsx
    │   ├── BlockedIps.jsx
    │   └── NotFound.jsx
    └── __tests__/
        ├── validation.test.js           # Unit tests for validators & strength meter
        ├── uiComponents.test.jsx        # UI tests for Modal, Tabs, LoadingState
        ├── integrationFlows.test.jsx    # Integration tests for Login/Register & LiveFeed
        ├── errorBoundaryAndExport.test.jsx # ErrorBoundary, NotFound & CSV export tests
        ├── rulesAndBlocked.test.jsx     # Rules regex sandbox & BlockedIps validation tests
        ├── inspectPage.test.jsx         # Inspect presets & verdict rendering tests
        └── dashboardAndIntel.test.jsx   # Dashboard KPI/export/error & GeoIP fetch tests
```

---

## 6. Running, Testing & Deploying

```bash
# 1. Start Java WebApiServer (port 4000, requires MySQL 8.0 running)
./start-web.sh

# 2. Install & run frontend dev server (port 5173)
npm install --prefix frontend
npm run dev --prefix frontend

# 3. Run Jest + React Testing Library suite (7 suites, 22 tests)
npm test --prefix frontend

# 4. Production build (outputs frontend/dist/)
npm run build --prefix frontend
```

- **Vercel / Netlify Ready:** Both `frontend/vercel.json` and `frontend/netlify.toml` + `frontend/public/_redirects` rewrite all SPA routes (`/*`) to `/index.html` so refreshing `/dashboard` or `/rules` never returns a 404.
