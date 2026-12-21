import React from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth } from "../contexts/auth-context";
import { LoadingState } from "./ui";

export default function ProtectedRoute({ children }) {
  const { status } = useAuth();
  const location = useLocation();

  if (status === "checking") return <LoadingState label="Checking session..." />;
  if (status !== "authenticated") {
    // Remember where the user was going so Login can send them back
    return <Navigate to="/login" replace state={{ from: location }} />;
  }

  return children;
}
