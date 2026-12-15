# ThreatGate Frontend — JavaScript & React Syllabus Topics Explained Simply

Every topic from the Frontend syllabus is used inside `frontend/` with **simple explanations**, **syntax**, and **where it appears in ThreatGate**.

---

## 1. HTML, CSS & Tailwind Utility Styling

- **Simple words:** HTML provides the semantic structure (`<header>`, `<main>`, `<aside>`, `<form>`, `<table>`), CSS controls layout/colors/animations, and Tailwind CSS applies utility classes (`flex`, `grid`, `bg-base`, `text-brand`) directly in JSX.
- **Where in ThreatGate:** `frontend/index.html`, `frontend/src/styles/index.css`, `frontend/tailwind.config.js`.
- **Syntax:**
```jsx
<main className="min-h-screen bg-[#030806] text-emerald-100 p-6 grid gap-6">
  <h1 className="text-2xl font-mono text-brand">ThreatGate Console</h1>
</main>
```

---

## 2. JavaScript & DOM Manipulation

- **Simple words:** React handles most DOM updates automatically, but for global keyboard shortcuts (`/` to focus search, `Escape` to close modals) or locking page scroll while a modal is open, we manipulate the browser `document` directly inside `useEffect` and clean up on unmount.
- **Where in ThreatGate:**
  - `frontend/src/components/LiveFeed.jsx`: listens for `/` keydown and calls `searchInputRef.current?.focus()`.
  - `frontend/src/components/ui/Modal.jsx`: locks `document.body.style.overflow = 'hidden'` and listens for `Escape`.
- **Syntax:**
```jsx
useEffect(() => {
  if (!isOpen) return;
  const onKeyDown = (e) => {
    if (e.key === 'Escape') onClose();
  };
  document.body.style.overflow = 'hidden';
  document.addEventListener('keydown', onKeyDown);
  return () => {
    document.body.style.overflow = '';
    document.removeEventListener('keydown', onKeyDown);
  };
}, [isOpen, onClose]);
```

---

## 3. React Components, Props, State & Hooks

- **Simple words:** Components are reusable UI functions. **Props** pass data *down* from parent to child; **`useState`** stores local changing values; **`useEffect`** runs side effects (API fetches, timers, listeners) when dependencies change.
- **Where in ThreatGate:** All files in `src/components/` and `src/pages/`.
- **Syntax:**
```jsx
function StatCard({ label, value, tone }) {
  return (
    <div className="rounded-lg border border-emerald-900/60 p-4">
      <p className="text-xs text-slate-400">{label}</p>
      <p className={`text-2xl font-bold ${tone}`}>{value}</p>
    </div>
  );
}
```

---

## 4. React Router, Navigation Layout & Protected Routes

- **Simple words:** React Router maps URL paths (`/dashboard`, `/rules`) to React components without full-page reloads. A layout component (`Sidebar.jsx`) stays visible across authenticated pages, and a `ProtectedRoute` wrapper blocks unauthorized access.
- **Where in ThreatGate:** `frontend/src/App.jsx`, `frontend/src/components/Sidebar.jsx`.
- **Syntax:**
```jsx
function ProtectedRoute({ children, adminOnly = false }) {
  const { user, isAdmin } = useAuth();
  if (!user) return <Navigate to="/login" replace />;
  if (adminOnly && !isAdmin) return <Navigate to="/dashboard" replace />;
  return children;
}
```

---

## 5. Context API (`AuthContext` & `ToastContext`)

- **Simple words:** Context shares global state (logged-in user, toast alerts) across deeply nested components without passing props manually through every level ("prop drilling").
- **Where in ThreatGate:** `frontend/src/context/AuthContext.jsx`, `frontend/src/context/ToastContext.jsx`.
- **Syntax:**
```jsx
const ToastContext = createContext(null);

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);
  const showToast = useCallback((message, type = 'info') => {
    const id = Date.now();
    setToasts((prev) => [...prev, { id, message, type }]);
    setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 3500);
  }, []);

  return (
    <ToastContext.Provider value={{ showToast }}>
      {children}
    </ToastContext.Provider>
  );
}

export const useToast = () => useContext(ToastContext);
```

---

## 6. Form Handling & Validation + Password Strength Meter

- **Simple words:** Controlled inputs bind `value` and `onChange` to React state so we can validate email format, password strength, regex syntax, or IP addresses before sending requests.
- **Where in ThreatGate:** `frontend/src/pages/Login.jsx`, `frontend/src/utils/validation.js`.
- **Syntax:**
```js
export function getPasswordStrength(password = '') {
  let score = 0;
  if (password.length >= 8) score++;
  if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score++;
  if (/\d/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;
  const labels = ['Too Weak', 'Weak', 'Fair', 'Good', 'Strong'];
  return { score, label: labels[score] };
}
```

---

## 7. Modals, Tabs, Dropdowns & Toast Notifications

- **Simple words:** Reusable UI primitives keep pages clean: `Modal` handles overlays, `Tabs` switches sections cleanly, `<select>` dropdowns filter categories/actions, and `ToastContext` shows non-blocking feedback after CRUD actions.
- **Where in ThreatGate:** `src/components/ui/Modal.jsx`, `src/components/ui/Tabs.jsx`, `src/context/ToastContext.jsx`.
- **Syntax:**
```jsx
<Tabs
  tabs={[
    { id: 'login', label: 'Sign In' },
    { id: 'register', label: 'Register Viewer' },
  ]}
  activeTab={mode}
  onChange={setMode}
/>
```

---

## 8. Search, Filter, Sort & Debounce (`useDebounce`)

- **Simple words:** Filtering/sorting lets users slice logs or rules quickly. **Debouncing** waits until the user pauses typing (e.g., `300 ms`) before updating the filter value, avoiding wasted re-renders on every keystroke.
- **Where in ThreatGate:** `frontend/src/hooks/useDebounce.js`, `frontend/src/components/LiveFeed.jsx`, `frontend/src/pages/Rules.jsx`.
- **Syntax:**
```js
export function useDebounce(value, delayMs = 300) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delayMs);
    return () => clearTimeout(timer);
  }, [value, delayMs]);
  return debounced;
}
```

---

## 9. Consuming REST APIs (`axios` + `fetch`), Loading States, Retry & Error Handling

- **Simple words:** Every API call tracks 3 states: `loading` (show spinner), `error` (show error banner + **Retry** button), and `data` (render UI). Axios interceptors handle `Authorization` headers and `401` redirects globally.
- **Where in ThreatGate:** `frontend/src/api/http.js`, `frontend/src/components/ui/LoadingState.jsx`, `frontend/src/pages/Dashboard.jsx`.
- **Syntax:**
```js
const http = axios.create({ baseURL: API_BASE_URL });

http.interceptors.request.use((config) => {
  const token = localStorage.getItem('tg_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});
```

---

## 10. Pagination & Infinite Scroll

- **Simple words:** Large tables shouldn't render thousands of rows at once. **Pagination** slices rows by page number (`slice(start, end)`), while **Infinite Scroll** appends the next batch when the user scrolls near the bottom or clicks Load More.
- **Where in ThreatGate:** `frontend/src/components/LiveFeed.jsx` (lets the user toggle between Pagination mode and Infinite Scroll mode).
- **Syntax:**
```jsx
const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
const visibleRows = viewMode === 'paged'
  ? filtered.slice((page - 1) * pageSize, page * pageSize)
  : filtered.slice(0, visibleCount);
```

---

## 11. CRUD Workflows (`Rules.jsx` & `BlockedIps.jsx`)

- **Simple words:** **C**reate (`POST`), **R**ead (`GET`), **U**pdate (`PATCH`/`PUT`), and **D**elete (`DELETE`) connect UI forms/modals to backend persistence and update state immediately.
- **Where in ThreatGate:**
  - `Rules.jsx`: Create custom regex rule, Read all 32+ rules, Update active/weight, Delete custom rule.
  - `BlockedIps.jsx`: Block IP (`POST`), List active blocks (`GET`), Unblock IP (`DELETE`).

---

## 12. Working with Third-Party APIs (`AbortController`)

- **Simple words:** Calling an external public API (`https://ipwho.is/<ip>`) enriches our local IP jail with country, ISP, and ASN details. Using `AbortController` cancels the network request if the user closes the modal early, preventing memory leaks.
- **Where in ThreatGate:** `frontend/src/components/ui/IpIntelModal.jsx`.
- **Syntax:**
```js
useEffect(() => {
  if (!ip) return;
  const controller = new AbortController();
  fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: controller.signal })
    .then((res) => res.json())
    .then((data) => setIntel(data))
    .catch((err) => {
      if (err.name !== 'AbortError') setError('Lookup failed');
    });
  return () => controller.abort();
}, [ip]);
```

---

## 13. Performance Optimization: `React.memo`, `useMemo`, `React.lazy` & `Suspense`

- **Simple words:**
  - `React.memo` skips re-rendering a child component if its props did not change (used on `StatCard`, `CategoryChart`, `TimelineChart`).
  - `useMemo` caches expensive filtered/sorted arrays between renders.
  - `React.lazy` + `<Suspense>` loads each route only when visited (**code splitting**), shrinking the initial bundle.
- **Where in ThreatGate:** `src/App.jsx`, `src/components/StatCard.jsx`, `src/components/CategoryChart.jsx`, `src/components/TimelineChart.jsx`.
- **Syntax:**
```jsx
const Dashboard = lazy(() => import('./pages/Dashboard'));

<Suspense fallback={<LoadingState message="Loading module..." />}>
  <Dashboard />
</Suspense>
```

---

## 14. Production Error Handling, DOM Blob Export & Regex Sandbox

- **Simple words:**
  - **`ErrorBoundary.jsx` (`getDerivedStateFromError` + `componentDidCatch`)** catches unexpected React render crashes and lets the user reset without a blank white screen.
  - **`NotFound.jsx`** handles unknown URLs cleanly (`HTTP 404 // ROUTE_NOT_FOUND`).
  - **DOM `Blob` Export (`exportData.js`)** converts dashboard logs or blocked IPs into CSV/JSON in the browser using `new Blob()`, `URL.createObjectURL()`, and a temporary `<a>` download link.
  - **Live Regex Sandbox (`Rules.jsx`)** tests `new RegExp(pattern, 'i').test(sample)` live inside the custom-rule modal before saving.

---

## 15. Testing with Jest & React Testing Library

- **Simple words:** **Unit tests** check pure functions (`validation.test.js`, `exportData` helpers); **UI tests** verify reusable components (`uiComponents.test.jsx`, `errorBoundaryAndExport.test.jsx`); **Integration tests** simulate user typing/clicking through Login, Registration, LiveFeed, Inspect, Rules sandbox, BlockedIps, Dashboard, and `IpIntelModal` (`7` suites, `22` tests).
- **Where in ThreatGate:** `frontend/src/__tests__/`, configured via `jest.config.cjs`, `babel.config.cjs`, and `src/setupTests.js`.
- **Syntax:**
```jsx
test('disables submit until valid fields are entered', () => {
  render(<Modal isOpen title="Add Rule" onClose={jest.fn()}>Body</Modal>);
  expect(screen.getByText('Add Rule')).toBeInTheDocument();
});
```

---

## 16. Build, Environment Variables & Deployment (Vercel / Netlify)

- **Simple words:** Vite reads `VITE_*` variables from `.env` at build time and outputs minified static files into `frontend/dist/`. SPA rewrite rules ensure deep links (`/dashboard`) serve `index.html`. GitHub Actions (`.github/workflows/ci.yml`) automatically runs `npm test` and `npm run build` on every push.
- **Where in ThreatGate:** `frontend/.env.example`, `frontend/src/config/env.js`, `frontend/vite.config.js`, `frontend/vercel.json`, `frontend/netlify.toml`, `frontend/public/_redirects`.
