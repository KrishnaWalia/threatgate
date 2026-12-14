import axios from 'axios';
import { API_BASE_URL } from '../config/env';

const http = axios.create({ baseURL: API_BASE_URL, timeout: 30000 });

http.interceptors.request.use((config) => {
  const token = localStorage.getItem('threatgate_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

http.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('threatgate_token');
      localStorage.removeItem('threatgate_user');
      if (typeof window !== 'undefined' && window.location.pathname !== '/login') {
        window.location.href = '/login';
      }
    }
    return Promise.reject(error);
  }
);

export default http;
export { API_BASE_URL };
