import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { apiUrl } from '../config.ts';
import type { AuthUser, LanguageCode } from '../types.ts';

interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  googleEnabled: boolean;
  sessionExpiredNotice: string | null;
  clearSessionNotice: () => void;
  refreshSession: () => Promise<void>;
  login: (payload: { email: string; password: string; rememberMe: boolean }) => Promise<AuthUser>;
  signup: (payload: {
    name: string;
    email: string;
    password: string;
    confirmPassword: string;
    acceptedTerms: boolean;
  }) => Promise<AuthUser>;
  logout: () => Promise<void>;
  updateProfile: (payload: { name: string; preferredLanguage: LanguageCode }) => Promise<AuthUser>;
  authFetch: (path: string, init?: RequestInit) => Promise<Response>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function readCookieValue(name: string): string | null {
  if (typeof document === 'undefined') return null;
  const match = document.cookie
    .split(';')
    .map((c) => c.trim())
    .find((c) => c.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.slice(name.length + 1)) : null;
}

/**
 * Provides cookie-backed session state across the app without storing
 * tokens or credentials in localStorage/sessionStorage.
 */
export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [googleEnabled, setGoogleEnabled] = useState(false);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [sessionExpiredNotice, setSessionExpiredNotice] = useState<string | null>(null);

  const ensureCsrf = useCallback(async (): Promise<string | null> => {
    const existing = csrfToken || readCookieValue('scamshield_csrf');
    if (existing) return existing;
    try {
      const res = await fetch(apiUrl('/api/auth/csrf'), {
        credentials: 'same-origin',
      });
      if (!res.ok) return null;
      const data = (await res.json()) as { csrfToken?: string };
      if (data.csrfToken) {
        setCsrfToken(data.csrfToken);
        return data.csrfToken;
      }
    } catch {
      // Handled by caller
    }
    return null;
  }, [csrfToken]);

  const refreshSession = useCallback(async () => {
    try {
      const res = await fetch(apiUrl('/api/auth/me'), {
        credentials: 'same-origin',
      });
      if (!res.ok) {
        setUser(null);
        return;
      }
      const data = (await res.json()) as {
        authenticated: boolean;
        user: AuthUser | null;
        sessionExpired?: boolean;
        csrfToken?: string;
        googleEnabled?: boolean;
      };
      if (data.csrfToken) {
        setCsrfToken(data.csrfToken);
      }
      setGoogleEnabled(Boolean(data.googleEnabled));
      setUser(data.authenticated ? data.user : null);
      if (data.sessionExpired) {
        setSessionExpiredNotice('Your session expired. Please sign in again.');
      }
    } catch {
      // Offline or initial render fallback — remain safely in guest mode
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  const authFetch = useCallback(
    async (path: string, init: RequestInit = {}): Promise<Response> => {
      const method = (init.method || 'GET').toUpperCase();
      const headers = new Headers(init.headers);
      if (!headers.has('Content-Type') && init.body) {
        headers.set('Content-Type', 'application/json');
      }
      headers.set('X-Requested-With', 'XMLHttpRequest');

      if (method !== 'GET' && method !== 'HEAD') {
        const token = (await ensureCsrf()) || readCookieValue('scamshield_csrf');
        if (token) {
          headers.set('X-CSRF-Token', token);
        }
      }

      const res = await fetch(apiUrl(path), {
        ...init,
        credentials: 'same-origin',
        headers,
      });

      if (res.status === 401) {
        setUser(null);
        setSessionExpiredNotice('Please sign in again to continue.');
      }
      return res;
    },
    [ensureCsrf],
  );

  const login = useCallback(
    async (payload: { email: string; password: string; rememberMe: boolean }): Promise<AuthUser> => {
      const res = await authFetch('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(data?.message || 'Unable to sign in right now. Please try again.');
      }
      if (data.csrfToken) setCsrfToken(data.csrfToken);
      setSessionExpiredNotice(null);
      setUser(data.user as AuthUser);
      return data.user as AuthUser;
    },
    [authFetch],
  );

  const signup = useCallback(
    async (payload: {
      name: string;
      email: string;
      password: string;
      confirmPassword: string;
      acceptedTerms: boolean;
    }): Promise<AuthUser> => {
      const res = await authFetch('/api/auth/signup', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(data?.message || 'Unable to create your account right now.');
      }
      if (data.csrfToken) setCsrfToken(data.csrfToken);
      setSessionExpiredNotice(null);
      setUser(data.user as AuthUser);
      return data.user as AuthUser;
    },
    [authFetch],
  );

  const logout = useCallback(async () => {
    try {
      await authFetch('/api/auth/logout', { method: 'POST' });
    } finally {
      setUser(null);
    }
  }, [authFetch]);

  const updateProfile = useCallback(
    async (payload: { name: string; preferredLanguage: LanguageCode }): Promise<AuthUser> => {
      const res = await authFetch('/api/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(data?.message || 'Could not update profile settings.');
      }
      setUser(data.user as AuthUser);
      return data.user as AuthUser;
    },
    [authFetch],
  );

  const clearSessionNotice = useCallback(() => {
    setSessionExpiredNotice(null);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        googleEnabled,
        sessionExpiredNotice,
        clearSessionNotice,
        refreshSession,
        login,
        signup,
        logout,
        updateProfile,
        authFetch,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider');
  }
  return ctx;
}
