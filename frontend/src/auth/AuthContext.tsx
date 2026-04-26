import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { loginWithPassword } from "../api/auth";
import { registerTokenProvider, registerUnauthorizedHandler } from "../api/client";

type AuthContextValue = {
  isAuthenticated: boolean;
  token: string | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
};

type StoredAuthState = {
  token: string;
  expiresAt: string;
};

const AUTH_STORAGE_KEY = "trivy.auth";

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const [token, setToken] = useState<string | null>(null);
  const [expiresAt, setExpiresAt] = useState<string | null>(null);

  useEffect(() => {
    const raw = sessionStorage.getItem(AUTH_STORAGE_KEY);
    if (!raw) {
      return;
    }

    try {
      const parsed = JSON.parse(raw) as Partial<StoredAuthState>;
      if (!parsed.token || !parsed.expiresAt) {
        sessionStorage.removeItem(AUTH_STORAGE_KEY);
        return;
      }

      const expiry = Date.parse(parsed.expiresAt);
      if (Number.isNaN(expiry) || expiry <= Date.now()) {
        sessionStorage.removeItem(AUTH_STORAGE_KEY);
        return;
      }

      setToken(parsed.token);
      setExpiresAt(parsed.expiresAt);
    } catch {
      sessionStorage.removeItem(AUTH_STORAGE_KEY);
    }
  }, []);

  const logout = useCallback(() => {
    setToken(null);
    setExpiresAt(null);
    sessionStorage.removeItem(AUTH_STORAGE_KEY);
  }, []);

  useEffect(() => {
    registerTokenProvider(() => token);
    registerUnauthorizedHandler(logout);
  }, [logout, token]);

  useEffect(() => {
    if (!expiresAt) {
      return;
    }

    const expiry = Date.parse(expiresAt);
    if (Number.isNaN(expiry) || expiry <= Date.now()) {
      logout();
      return;
    }

    const timeout = globalThis.setTimeout(() => {
      logout();
    }, Math.max(expiry - Date.now(), 0));

    return () => globalThis.clearTimeout(timeout);
  }, [expiresAt, logout]);

  const login = useCallback(async (username: string, password: string) => {
    const response = await loginWithPassword(username, password);
    const nextState: StoredAuthState = {
      token: response.accessToken,
      expiresAt: response.expiresAt,
    };

    sessionStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(nextState));
    setToken(nextState.token);
    setExpiresAt(nextState.expiresAt);
  }, []);

  const value = useMemo<AuthContextValue>(() => ({
    isAuthenticated: Boolean(token),
    token,
    login,
    logout,
  }), [login, logout, token]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return context;
}
