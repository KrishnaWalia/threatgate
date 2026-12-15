import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../context/AuthContext';
import { ToastProvider } from '../context/ToastContext';
import Rules from '../pages/Rules';
import BlockedIps from '../pages/BlockedIps';
import http from '../api/http';

jest.mock('../api/http', () => ({
  __esModule: true,
  default: {
    get: jest.fn(),
    post: jest.fn(),
    patch: jest.fn(),
    delete: jest.fn(),
  },
}));

describe('Integration: Rules live regex sandbox & BlockedIps validation', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    localStorage.clear();
    localStorage.setItem(
      'threatgate_user',
      JSON.stringify({ id: 1, org_id: 1, email: 'admin@threatgate.dev', role: 'admin' })
    );
  });

  test('Rules loads CRS entries, filters tabs, and validates live regex sandbox', async () => {
    http.get.mockResolvedValueOnce({
      data: {
        rules: [
          { id: 1, category: 'sqli', pattern: '\\bunion\\b', weight: 80, is_active: true, description: 'SQLi union' },
          { id: 10, category: 'xss', pattern: '<\\s*script', weight: 80, is_active: true, description: 'XSS script' },
        ],
      },
    });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ToastProvider>
          <AuthProvider>
            <Rules />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText('SQLi union')).toBeInTheDocument();
    expect(screen.getByText('XSS script')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /XSS/i }));
    expect(screen.queryByText('SQLi union')).not.toBeInTheDocument();
    expect(screen.getByText('XSS script')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /\+ New Custom Rule/i }));
    const patternInput = screen.getByPlaceholderText('\\bforbidden_token\\b');
    const sampleInput = screen.getByLabelText(/Test Sample Payload/i);

    fireEvent.change(patternInput, { target: { value: '([unclosed' } });
    expect(screen.getByTestId('regex-sandbox-status')).toHaveTextContent(/INVALID REGEX/i);

    fireEvent.change(patternInput, { target: { value: 'secret_key' } });
    fireEvent.change(sampleInput, { target: { value: '/api?token=secret_key' } });
    expect(screen.getByTestId('regex-sandbox-status')).toHaveTextContent(/MATCHES/i);

    fireEvent.change(sampleInput, { target: { value: '/api?token=hello' } });
    expect(screen.getByTestId('regex-sandbox-status')).toHaveTextContent(/NO MATCH/i);
  });

  test('BlockedIps validates IP input before calling API and blocks valid IPv4', async () => {
    http.get.mockResolvedValue({ data: { blockedIps: [] } });
    http.post.mockResolvedValueOnce({
      data: {
        blockedIp: {
          id: 7,
          org_id: 1,
          ip_address: '198.51.100.99',
          reason: 'Scanner abuse',
          blocked_at: new Date().toISOString(),
          expires_at: null,
        },
      },
    });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ToastProvider>
          <AuthProvider>
            <BlockedIps />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await screen.findByText(/No blocked IPs right now/i);

    const ipInput = screen.getByPlaceholderText('203.0.113.50');
    fireEvent.change(ipInput, { target: { value: '999.999.999.999' } });
    fireEvent.click(screen.getByRole('button', { name: /Block IP/i }));

    expect(await screen.findByText(/Enter a valid IPv4 or IPv6 address/i)).toBeInTheDocument();
    expect(http.post).not.toHaveBeenCalled();

    fireEvent.change(ipInput, { target: { value: '198.51.100.99' } });
    fireEvent.change(screen.getByPlaceholderText('Manual admin block'), {
      target: { value: 'Scanner abuse' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Block IP/i }));

    await waitFor(() => {
      expect(http.post).toHaveBeenCalledWith('/api/dashboard/blocked-ips', {
        ip_address: '198.51.100.99',
        reason: 'Scanner abuse',
        duration_minutes: 5,
      });
    });
    expect(await screen.findByText('198.51.100.99')).toBeInTheDocument();
  });
});
