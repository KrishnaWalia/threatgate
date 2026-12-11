import { createContext, useContext, useState, useCallback } from 'react';
import http from '../api/http';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    const stored = localStorage.getItem('threatgate_user');
    return stored ? JSON.parse(stored) : null;
  });
  const [error, setError] = useState('');

  const login = useCallback(async (email, password) => {
    setError('');
    try {
      const { data } = await http.post('/api/auth/login', { email, password });
      localStorage.setItem('threatgate_token', data.token);
      localStorage.setItem('threatgate_user', JSON.stringify(data.user));
      setUser(data.user);
      return true;
    } catch (err) {
      setError(err.response?.data?.error || 'Login failed. Check your connection and try again.');
      return false;
    }
  }, []);

  const register = useCallback(async (email, password) => {
    setError('');
    try {
      const { data } = await http.post('/api/auth/register', { email, password });
      localStorage.setItem('threatgate_token', data.token);
      localStorage.setItem('threatgate_user', JSON.stringify(data.user));
      setUser(data.user);
      return true;
    } catch (err) {
      setError(err.response?.data?.error || 'Registration failed.');
      return false;
    }
  }, []);

  const launchTryMode = useCallback(async () => {
    setError('');
    try {
      const { data } = await http.post('/api/auth/login', {
        email: 'admin@threatgate.dev',
        password: 'Admin123!',
      });
      localStorage.setItem('threatgate_token', data.token);
      localStorage.setItem('threatgate_user', JSON.stringify(data.user));
      setUser(data.user);
      await http.post('/api/waf/try-mode', { count: 500 });
      return true;
    } catch (err) {
      setError(err.response?.data?.error || 'Could not start Try Mode. Is the Java backend running on port 4000?');
      return false;
    }
  }, []);

  const logout = useCallback(() => {
    localStorage.removeItem('threatgate_token');
    localStorage.removeItem('threatgate_user');
    setUser(null);
  }, []);

  const isAdmin = user?.role === 'admin';

  return (
    <AuthContext.Provider value={{ user, login, register, launchTryMode, logout, error, setError, isAdmin }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside an AuthProvider');
  return ctx;
}
