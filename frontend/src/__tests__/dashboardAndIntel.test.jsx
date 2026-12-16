import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../context/AuthContext';
import { ToastProvider } from '../context/ToastContext';
import Dashboard from '../pages/Dashboard';
import IpIntelModal from '../components/ui/IpIntelModal';
import http from '../api/http';
import { exportRowsToCsv, exportJsonFile } from '../utils/exportData';

jest.mock('../api/http', () => ({
  __esModule: true,
  default: {
    get: jest.fn(),
    post: jest.fn(),
  },
}));

jest.mock('../utils/exportData', () => ({
  exportRowsToCsv: jest.fn(),
  exportJsonFile: jest.fn(),
}));

describe('Integration: Dashboard KPIs/Export/Error & IpIntelModal GeoIP', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    localStorage.clear();
    localStorage.setItem(
      'threatgate_user',
      JSON.stringify({ id: 1, org_id: 1, email: 'admin@threatgate.dev', role: 'admin' })
    );
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  test('Dashboard renders live KPI metrics and triggers CSV and JSON audit exports', async () => {
    const sampleLogs = [
      {
        id: 1,
        ip_address: '198.51.100.10',
        method: 'GET',
        path: '/api/users?id=1=1',
        category: 'sqli',
        risk_score: 70,
        action: 'blocked',
        user_agent: 'curl/8.4',
        created_at: new Date().toISOString(),
      },
    ];
    const sampleStats = {
      totalRequests: 120,
      totalBlocked: 45,
      totalAllowed: 75,
      activeBlockedIps: 2,
      byCategory: [{ category: 'sqli', count: 45 }],
      timeline: [{ bucket: '10:00', allowed: 10, blocked: 5 }],
    };

    const sampleTables = {
      database: 'threatgate',
      tableCount: 5,
      tables: [
        { name: 'orgs', rows: 1 },
        { name: 'users', rows: 2 },
        { name: 'rules', rows: 32 },
        { name: 'attack_logs', rows: 120 },
        { name: 'blocked_ips', rows: 2 },
      ],
    };

    http.get.mockImplementation((url) => {
      if (url.includes('/api/dashboard/logs')) return Promise.resolve({ data: { logs: sampleLogs } });
      if (url.includes('/api/dashboard/stats')) return Promise.resolve({ data: sampleStats });
      if (url.includes('/api/dashboard/tables')) return Promise.resolve({ data: sampleTables });
      return Promise.resolve({ data: {} });
    });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ToastProvider>
          <AuthProvider>
            <Dashboard />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText('32')).toBeInTheDocument();
    expect(screen.getAllByText('120').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('45').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('75')).toBeInTheDocument();
    expect(screen.getByText(/5 tables/i)).toBeInTheDocument();
    expect(screen.getByText('attack_logs')).toBeInTheDocument();
    expect(screen.getByText('blocked_ips')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Export CSV/i }));
    expect(exportRowsToCsv).toHaveBeenCalledWith(
      expect.arrayContaining(['id', 'ip_address', 'path', 'action']),
      sampleLogs,
      'threatgate-audit-logs.csv'
    );

    fireEvent.click(screen.getByRole('button', { name: /Export JSON/i }));
    expect(exportJsonFile).toHaveBeenCalledWith(
      expect.objectContaining({ stats: sampleStats, logs: sampleLogs }),
      'threatgate-audit-report.json'
    );
  });

  test('Dashboard displays error retry banner when API call fails', async () => {
    http.get.mockRejectedValue(new Error('Network Error'));

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ToastProvider>
          <AuthProvider>
            <Dashboard />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText(/Could not reach the ThreatGate API/i)).toBeInTheDocument();
  });

  test('IpIntelModal detects RFC-5737 sandbox IPs and queries fetch() for public GeoIP', async () => {
    const fetchMock = jest.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        success: true,
        ip: '8.8.8.8',
        country: 'United States',
        country_code: 'US',
        city: 'Mountain View',
        region: 'California',
        connection: { org: 'Google LLC', asn: 15169 },
        timezone: { id: 'America/Los_Angeles' },
      }),
    });
    global.fetch = fetchMock;

    render(<IpIntelModal ip="198.51.100.77" onClose={jest.fn()} />);

    expect(await screen.findByText(/RFC-5737 \/ Internal Sandbox Network/i)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: '8.8.8.8' }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith('https://ipwho.is/8.8.8.8', expect.any(Object));
    });
    expect(await screen.findByText('Google LLC')).toBeInTheDocument();
    expect(screen.getByText(/United States \(US\)/i)).toBeInTheDocument();
  });
});
