import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../context/AuthContext';
import { ToastProvider } from '../context/ToastContext';
import Inspect from '../pages/Inspect';
import http from '../api/http';

jest.mock('../api/http', () => ({
  __esModule: true,
  default: {
    post: jest.fn(),
  },
}));

describe('Integration: Inspect page presets & WAF verdicts', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    localStorage.clear();
    localStorage.setItem(
      'threatgate_user',
      JSON.stringify({ id: 1, org_id: 1, email: 'admin@threatgate.dev', role: 'admin' })
    );
  });

  test('Clicking SQLi preset posts to /api/waf/inspect and displays BLOCKED verdict', async () => {
    http.post.mockResolvedValueOnce({
      data: {
        blocked: true,
        httpStatus: 403,
        category: 'sqli',
        riskScore: 70,
        reason: 'Blocked as sqli (risk=70)',
      },
    });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ToastProvider>
          <AuthProvider>
            <Inspect />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    fireEvent.click(screen.getByRole('button', { name: 'SQLi (/api/ 1=1)' }));

    await waitFor(() => {
      expect(http.post).toHaveBeenCalledWith(
        '/api/waf/inspect',
        expect.objectContaining({
          method: 'GET',
          path: '/api/ 1=1',
        })
      );
    });

    expect(await screen.findByText(/BLOCKED · HTTP 403/i)).toBeInTheDocument();
    expect(screen.getAllByText('70').length).toBeGreaterThanOrEqual(1);
  });

  test('Clicking Benign preset posts to /api/waf/inspect and displays ALLOWED HTTP 200', async () => {
    http.post.mockResolvedValueOnce({
      data: {
        blocked: false,
        httpStatus: 200,
        category: 'none',
        riskScore: 0,
        reason: 'Allowed',
      },
    });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ToastProvider>
          <AuthProvider>
            <Inspect />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    fireEvent.click(screen.getByRole('button', { name: "Benign (O'Brien)" }));

    await waitFor(() => {
      expect(http.post).toHaveBeenCalledWith(
        '/api/waf/inspect',
        expect.objectContaining({
          path: "/search?q=O'Brien",
        })
      );
    });

    expect(await screen.findByText(/ALLOWED · HTTP 200/i)).toBeInTheDocument();
  });
});
