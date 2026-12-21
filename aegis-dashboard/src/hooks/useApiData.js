import { useCallback, useEffect, useRef, useState } from "react";
import { apiGet, UnauthorizedError } from "../services/api";
import { useAuth } from "../contexts/auth-context";

/**
 * Fetch `path` with the session cookie and optionally re-poll every `interval` ms.
 * Signs the user out if the backend rejects the session.
 * Keeps the last good data if a later poll fails, so panels don't blank out.
 * Only the newest request may update state: when `path` changes (paging, filters) a slow
 * response for the old path is dropped instead of overwriting the new data.
 */
export function useApiData(path, { interval = 0 } = {}) {
  const { isAuthenticated, logout } = useAuth();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const latestRef = useRef(0);

  const load = useCallback(async () => {
    if (!isAuthenticated || !path) return;
    const requestId = ++latestRef.current;
    const isCurrent = () => requestId === latestRef.current;
    try {
      const result = await apiGet(path);
      if (!isCurrent()) return;
      setData(result);
      setError("");
    } catch (err) {
      if (!isCurrent()) return;
      if (err instanceof UnauthorizedError) {
        logout();
        return;
      }
      setError(err.message || "Failed to load data");
    } finally {
      if (isCurrent()) setLoading(false);
    }
  }, [path, isAuthenticated, logout]);

  useEffect(() => {
    setLoading(true);
    load();
    const iv = interval > 0 ? setInterval(load, interval) : null;
    return () => {
      latestRef.current += 1; // invalidate anything still in flight for the old path
      if (iv) clearInterval(iv);
    };
  }, [load, interval]);

  return { data, error, loading, reload: load };
}
