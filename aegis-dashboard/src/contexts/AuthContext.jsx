import { useCallback, useEffect, useMemo, useState } from "react";
import { apiGet, loginRequest, UnauthorizedError } from "../services/api";
import { AuthContext } from "./auth-context";

const TOKEN_KEY = "aegis_token";

/** Returns true if the JWT is missing, malformed or past its `exp` claim. */
function isTokenExpired(token) {
  try {
    const payload = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    return typeof payload.exp === "number" && payload.exp * 1000 <= Date.now();
  } catch {
    return true;
  }
}

function loadStoredToken() {
  const stored = localStorage.getItem(TOKEN_KEY);
  return stored && !isTokenExpired(stored) ? stored : null;
}

export function AuthProvider({ children }) {
  const [token, setToken] = useState(loadStoredToken);
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (token) {
      localStorage.setItem(TOKEN_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_KEY);
    }
  }, [token]);

  const logout = useCallback(() => {
    setError("");
    setUser(null);
    setToken(null);
  }, []);

  const refreshUser = useCallback(async () => {
    if (!token) return;
    try {
      setUser(await apiGet("/api/auth/me", token));
    } catch (err) {
      if (err instanceof UnauthorizedError) logout();
      // Backend unreachable: keep the token; pages show their own errors
    }
  }, [token, logout]);

  useEffect(() => {
    if (token) {
      refreshUser();
    } else {
      setUser(null);
    }
  }, [token, refreshUser]);

  const login = useCallback(async (email, password) => {
    setError("");
    setLoading(true);
    try {
      const data = await loginRequest(email, password);
      setToken(data.access_token);
      return true;
    } catch (err) {
      setError(err.message || "Could not reach the backend");
      return false;
    } finally {
      setLoading(false);
    }
  }, []);

  const value = useMemo(
    () => ({ token, user, isAuthenticated: !!token, login, logout, refreshUser, loading, error }),
    [token, user, login, logout, refreshUser, loading, error]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
