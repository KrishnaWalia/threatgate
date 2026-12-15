import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../context/AuthContext';
import { ToastProvider } from '../context/ToastContext';
import Login from '../pages/Login';
import LiveFeed from '../components/LiveFeed';
import http from '../api/http';

jest.mock('../api/http', () => ({
  __esModule: true,
  default: {
    post: jest.fn(),
    get: jest.fn(),
    patch: jest.fn(),
    delete: jest.fn(),
  },
}));

describe('Integration: Validated Registration, Login & LiveFeed Search/Sort/Pagination', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    localStorage.clear();
  });

  test('Registration tab validates mismatched passwords and submits valid viewer account', async () => {
    http.post.mockResolvedValueOnce({
      data: {
        token: 'test-jwt-token',
        user: { id: 9, org_id: 1, email: 'newviewer@org.com', role: 'viewer' },
      },
    });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ToastProvider>
          <AuthProvider>
            <Login />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    fireEvent.click(screen.getByRole('tab', { name: /Register Viewer/i }));

    fireEvent.change(screen.getByLabelText(/^Email$/i), { target: { value: 'newviewer@org.com' } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: 'Secure123!' } });
    fireEvent.change(screen.getByLabelText(/Confirm Password/i), { target: { value: 'Mismatch!' } });

    fireEvent.click(screen.getByRole('button', { name: /REGISTER VIEWER/i }));
    expect(await screen.findByText(/Passwords do not match/i)).toBeInTheDocument();
    expect(http.post).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText(/Confirm Password/i), { target: { value: 'Secure123!' } });
    fireEvent.click(screen.getByRole('button', { name: /REGISTER VIEWER/i }));

    await waitFor(() => {
      expect(http.post).toHaveBeenCalledWith('/api/auth/register', {
        email: 'newviewer@org.com',
        password: 'Secure123!',
      });
    });
  });

  test('LiveFeed supports pagination, sorting, and expandable row details', () => {
    const sampleLogs = Array.from({ length: 20 }, (_, i) => ({
      id: i + 1,
      ip_address: `198.51.100.${i + 1}`,
      method: 'GET',
      path: `/api/item-${i + 1}`,
      category: i % 2 === 0 ? 'sqli' : 'none',
      risk_score: i * 5,
      action: i % 2 === 0 ? 'blocked' : 'allowed',
      user_agent: 'jest-agent/1.0',
      created_at: new Date().toISOString(),
    }));

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <LiveFeed logs={sampleLogs} paused={false} onTogglePause={() => {}} onRefresh={() => {}} />
      </MemoryRouter>
    );

    expect(screen.getByText('/api/item-20')).toBeInTheDocument();
    expect(screen.queryByText('/api/item-1')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Next/i }));
    expect(screen.getByText('/api/item-1')).toBeInTheDocument();

    fireEvent.click(screen.getByText('/api/item-1'));
    expect(screen.getByText(/jest-agent\/1\.0/i)).toBeInTheDocument();
  });
});
