import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import ErrorBoundary from '../components/ui/ErrorBoundary';
import NotFound from '../pages/NotFound';
import { AuthProvider } from '../context/AuthContext';
import { escapeCsvCell, formatCsvContent } from '../utils/exportData';

describe('Unit & UI: ErrorBoundary, NotFound & CSV export helpers', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    localStorage.clear();
  });

  test('escapeCsvCell and formatCsvContent quote commas, quotes, and newlines', () => {
    expect(escapeCsvCell('plain')).toBe('plain');
    expect(escapeCsvCell('a,b')).toBe('"a,b"');
    expect(escapeCsvCell('say "hi"')).toBe('"say ""hi"""');
    expect(escapeCsvCell(null)).toBe('');

    const csv = formatCsvContent(
      ['id', 'path', 'note'],
      [
        { id: 1, path: '/search?q=1,2', note: 'quote "x"' },
        { id: 2, path: '/ok', note: 'line1\nline2' },
      ]
    );
    expect(csv).toBe('id,path,note\n1,"/search?q=1,2","quote ""x"""\n2,/ok,"line1\nline2"');
  });

  test('ErrorBoundary catches render errors and recovers on Try Again', () => {
    jest.spyOn(console, 'error').mockImplementation(() => {});
    const state = { crash: true };

    function Bomb() {
      if (state.crash) {
        throw new Error('Simulated render failure');
      }
      return <div>Recovered UI</div>;
    }

    render(
      <ErrorBoundary>
        <Bomb />
      </ErrorBoundary>
    );

    expect(screen.getByRole('alert')).toBeInTheDocument();
    expect(screen.getByText(/Simulated render failure/i)).toBeInTheDocument();

    state.crash = false;
    fireEvent.click(screen.getByRole('button', { name: /Try Again/i }));
    expect(screen.getByText('Recovered UI')).toBeInTheDocument();
  });

  test('NotFound renders 404 hacker terminal screen and home link', () => {
    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <AuthProvider>
          <NotFound />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(screen.getByText('404')).toBeInTheDocument();
    expect(screen.getByText(/ROUTE_NOT_FOUND/i)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Return Home/i })).toHaveAttribute('href', '/');
  });
});
