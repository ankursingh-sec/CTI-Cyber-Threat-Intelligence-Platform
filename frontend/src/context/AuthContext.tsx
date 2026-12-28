import React, { createContext, useContext, useState, useEffect } from 'react';
import axios from 'axios';

export interface AuthUser {
  id?: string;
  name: string;
  email: string;
  role: string;
  avatar?: string;
}

export interface RegisterPayload {
  name: string;
  email: string;
  password: string;
  role?: string;
}

interface AuthContextType {
  user: AuthUser | null;
  token: string | null;
  isAuthenticated: boolean;
  login: (email: string, password?: string) => Promise<void>;
  register: (payload: RegisterPayload) => Promise<void>;
  loginWithSSO: () => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

const API_BASE_URL = import.meta.env.VITE_API_URL || import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [token, setToken] = useState<string | null>(() => {
    const t = localStorage.getItem('cti_auth_token');
    if (!t || t === 'dev-local-jwt-token' || t === 'sso-enterprise-token') {
      localStorage.removeItem('cti_auth_token');
      localStorage.removeItem('cti_user_session');
      return null;
    }
    return t;
  });

  const [user, setUser] = useState<AuthUser | null>(() => {
    const saved = localStorage.getItem('cti_user_session');
    const savedToken = localStorage.getItem('cti_auth_token');
    if (saved && savedToken && savedToken !== 'dev-local-jwt-token' && savedToken !== 'sso-enterprise-token') {
      try {
        return JSON.parse(saved);
      } catch {
        return null;
      }
    }
    localStorage.removeItem('cti_user_session');
    return null;
  });

  const isAuthenticated = Boolean(user && token);

  useEffect(() => {
    if (user) {
      localStorage.setItem('cti_user_session', JSON.stringify(user));
    } else {
      localStorage.removeItem('cti_user_session');
    }
  }, [user]);

  useEffect(() => {
    if (token) {
      localStorage.setItem('cti_auth_token', token);
    } else {
      localStorage.removeItem('cti_auth_token');
    }
  }, [token]);

  useEffect(() => {
    const handleUnauthorized = () => {
      setUser(null);
      setToken(null);
      localStorage.removeItem('cti_auth_token');
      localStorage.removeItem('cti_user_session');
    };
    window.addEventListener('cti_unauthorized', handleUnauthorized);
    return () => window.removeEventListener('cti_unauthorized', handleUnauthorized);
  }, []);

  const register = async (payload: RegisterPayload) => {
    try {
      const res = await axios.post(`${API_BASE_URL}/api/auth/register`, payload);
      if (res.data && res.data.success) {
        const { user: userData, token: authToken } = res.data.data;
        const authUser: AuthUser = {
          id: userData.id,
          name: userData.name,
          email: userData.email,
          role: userData.role,
          avatar: 'https://images.unsplash.com/photo-1534528741775-53994a69daeb?w=150',
        };
        setUser(authUser);
        setToken(authToken);
        return;
      }
      throw new Error(res.data?.error?.message || 'Registration failed');
    } catch (err: any) {
      const msg = err?.response?.data?.error?.message || err?.response?.data?.message || err?.message || 'Registration failed';
      throw new Error(msg);
    }
  };

  const login = async (email: string, password?: string) => {
    if (!password) {
      throw new Error('Password is required');
    }
    try {
      const res = await axios.post(`${API_BASE_URL}/api/auth/login`, { email, password });
      if (res.data && res.data.success) {
        const { user: userData, token: authToken } = res.data.data;
        const authUser: AuthUser = {
          id: userData.id,
          name: userData.name,
          email: userData.email,
          role: userData.role,
          avatar: 'https://images.unsplash.com/photo-1534528741775-53994a69daeb?w=150',
        };
        setUser(authUser);
        setToken(authToken);
        return;
      }
      throw new Error(res.data?.error?.message || 'Authentication failed');
    } catch (err: any) {
      const msg = err?.response?.data?.error?.message || err?.response?.data?.message || err?.message || 'Authentication failed. Please check your credentials.';
      throw new Error(msg);
    }
  };

  const loginWithSSO = async () => {
    throw new Error('Enterprise SSO authentication is not configured for this environment. Please log in with email and password.');
  };

  const logout = () => {
    setUser(null);
    setToken(null);
    localStorage.removeItem('cti_auth_token');
    localStorage.removeItem('cti_user_session');
  };

  return (
    <AuthContext.Provider value={{ user, token, isAuthenticated, login, register, loginWithSSO, logout }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
