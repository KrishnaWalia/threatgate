# ThreatGate Frontend (React + Vite)

Neon-green Hacker Terminal SPA for **ThreatGate**, aligned strictly with the Frontend syllabus (**React 18**, **React Router v6**, **Context API**, **Axios + `fetch`**, **Tailwind CSS**, **Jest + React Testing Library**, and **Vite**). Connects directly to the Core Java `WebApiServer` REST API (`http://localhost:4000` locally or Render HTTPS in production).

---

## Tech Stack

- **UI & Routing:** `react`, `react-dom`, `react-router-dom` (`React.lazy` + `<Suspense>` code splitting, `ProtectedRoute`, `ErrorBoundary`, `404 NotFound`)
- **State & Alerts:** Context API (`AuthContext`, `ToastContext`)
- **Networking:** `axios` (Bearer token & `401` interceptors, 30s timeout) + native `fetch()` with `AbortController` for 3rd-party GeoIP lookup (`https://ipwho.is`)
- **Styling:** Tailwind CSS (`#030806` base, `#00FF66` neon green, `#00E5FF` cyan, `#FF2E54` crimson) + pure-SVG memoized charts
- **Testing:** Jest + React Testing Library (`5` test suites, `17` tests)

---

## Setup & Scripts

```bash
# Install dependencies (from repo root or inside frontend/)
npm install

# Run development server (http://localhost:5173)
npm run dev

# Run Jest + React Testing Library test suites (5 suites / 17 tests)
npm test

# Build optimized code-split bundle into dist/
npm run build
```

---

## Environment Variables

Copy `.env.example` to `.env.local`:

```env
VITE_API_URL=http://localhost:4000
VITE_GEOIP_API_URL=https://ipwho.is
```

For production on Vercel, set `VITE_API_URL` to your live HTTPS Render URL (for example `https://threatgate-api.onrender.com`).

---

## Key Modules & Pages

| Path | Purpose |
| :--- | :--- |
| `src/pages/Landing.jsx` | Public Neon-Green Hacker CLI simulator & recent traffic overview |
| `src/pages/Login.jsx` | Sign-In + validated Viewer Registration with 4-bar password strength meter |
| `src/pages/Dashboard.jsx` | KPI cards, pure-SVG charts, `LiveFeed` (`/` shortcut, debounce, pagination/infinite scroll), CSV/JSON audit export |
| `src/pages/Inspect.jsx` | Interactive HTTP request WAF tester + Try Mode launcher |
| `src/pages/Rules.jsx` | 32 OWASP CRS rules viewer, Admin CRUD modals & live regex sandbox tester |
| `src/pages/BlockedIps.jsx` | Admin IP jail, CSV export, manual block validation & `IpIntelModal` GeoIP lookup |
| `src/pages/NotFound.jsx` | Custom `HTTP 404 // ROUTE_NOT_FOUND` fallback page |
| `src/components/ui/ErrorBoundary.jsx` | Production render crash boundary with recovery reset |
| `src/utils/exportData.js` | Pure-JS RFC-4180 CSV & JSON DOM `Blob` export utilities |

---

## Vercel & Netlify Deployment

SPA route rewrites (`/* -> /index.html`) are pre-configured in [vercel.json](vercel.json), [netlify.toml](netlify.toml), and [public/_redirects](public/_redirects). Set **Root Directory** to `frontend`, **Build Command** to `npm run build`, and **Output Directory** to `dist`.
