import { useCallback, useEffect, useRef, useState } from "react";
import { apiGet, UnauthorizedError } from "../services/api";
import { useAuth } from "../contexts/auth-context";

/**
 * Fetch `path` with the user's token and optionally re-poll every `interval` ms.
 * Signs the user out if the backend rejects the token.
 * Keeps the last good data if a later poll fails, so panels don't blank out.
 */
export function useApiData(path, { interval = 0 } = {}) {
  const { token, logout } = useAuth();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const activeRef = useRef(true);

  const load = useCallback(async () => {
    if (!token || !path) return;
    try {
      const result = await apiGet(path, token);
      if (!activeRef.current) return;
      setData(result);
      setError("");
    } catch (err) {
      if (!activeRef.current) return;
      if (err instanceof UnauthorizedError) {
        logout();
        return;
      }
      setError(err.message || "Failed to load data");
    } finally {
      if (activeRef.current) setLoading(false);
    }
  }, [path, token, logout]);

  useEffect(() => {
    activeRef.current = true;
    setLoading(true);
    load();
    const iv = interval > 0 ? setInterval(load, interval) : null;
    return () => {
      activeRef.current = false;
      if (iv) clearInterval(iv);
    };
  }, [load, interval]);

  return { data, error, loading, reload: load };
}
