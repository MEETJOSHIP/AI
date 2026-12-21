import { useCallback, useEffect, useMemo, useState } from "react";
import { loginRequest } from "../services/api";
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
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (token) {
      localStorage.setItem(TOKEN_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_KEY);
    }
  }, [token]);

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

  const logout = useCallback(() => {
    setError("");
    setToken(null);
  }, []);

  const value = useMemo(
    () => ({ token, isAuthenticated: !!token, login, logout, loading, error }),
    [token, login, logout, loading, error]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
