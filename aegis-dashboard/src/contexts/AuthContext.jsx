import { useCallback, useEffect, useMemo, useState } from "react";
import { apiGet, loginRequest, logoutRequest, setCsrfToken, UnauthorizedError } from "../services/api";
import { AuthContext } from "./auth-context";

// Older builds kept the JWT in localStorage. Sessions are cookie-based now; drop any leftover.
localStorage.removeItem("aegis_token");

/**
 * status: "checking" while we ask the backend whether the session cookie is valid,
 * then "authenticated" or "guest". Nothing about the session is stored in the browser
 * except the httpOnly cookie, which page scripts can't read.
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [status, setStatus] = useState("checking");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const applySession = useCallback((me) => {
    setCsrfToken(me.csrf_token);
    setUser(me);
    setStatus("authenticated");
  }, []);

  const clearSession = useCallback(() => {
    setCsrfToken(null);
    setUser(null);
    setStatus("guest");
  }, []);

  const refreshUser = useCallback(async () => {
    try {
      applySession(await apiGet("/api/auth/me"));
    } catch (err) {
      if (err instanceof UnauthorizedError) clearSession();
      else setStatus((s) => (s === "checking" ? "guest" : s)); // backend down at start-up
    }
  }, [applySession, clearSession]);

  useEffect(() => {
    refreshUser();
  }, [refreshUser]);

  /** Called on a 401 from any page: the session is gone server-side. */
  const logout = useCallback(() => {
    setError("");
    clearSession();
  }, [clearSession]);

  /** The user clicked "Log out": clear the cookie on the server too. */
  const signOut = useCallback(async () => {
    try {
      await logoutRequest();
    } catch {
      // Unreachable backend: the cookie expires on its own; still leave the app
    }
    logout();
  }, [logout]);

  const login = useCallback(async (email, password) => {
    setError("");
    setLoading(true);
    try {
      const data = await loginRequest(email, password);
      setCsrfToken(data.csrf_token);
      applySession(await apiGet("/api/auth/me"));
      return true;
    } catch (err) {
      setError(err.message || "Could not reach the backend");
      return false;
    } finally {
      setLoading(false);
    }
  }, [applySession]);

  const value = useMemo(
    () => ({
      user, status, isAuthenticated: status === "authenticated", login, logout, signOut, refreshUser, loading, error,
    }),
    [user, status, login, logout, signOut, refreshUser, loading, error]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
