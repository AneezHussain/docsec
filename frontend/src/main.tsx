import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "./index.css";
import App from "./App";
import { LoginForm } from "./components/LoginForm";
import { AuthProvider, useAuth } from "./auth/AuthContext";
import { debugLog, debugWarn, isDebugEnabled } from "./utils/debug";

const queryClient = new QueryClient();

function setupDiagnostics() {
  if (!isDebugEnabled()) {
    return;
  }

  debugLog("diag", "debug diagnostics enabled");

  globalThis.addEventListener("error", (event) => {
    debugWarn("diag", "window error", {
      message: event.message,
      filename: event.filename,
      lineno: event.lineno,
      colno: event.colno,
    });
  });

  globalThis.addEventListener("unhandledrejection", (event) => {
    debugWarn("diag", "unhandled promise rejection", {
      reason: String(event.reason),
    });
  });

  if ("PerformanceObserver" in globalThis) {
    try {
      const observer = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          if (entry.duration >= 120) {
            debugWarn("diag", "long task detected", {
              durationMs: Math.round(entry.duration),
              startTimeMs: Math.round(entry.startTime),
              name: entry.name,
            });
          }
        }
      });

      observer.observe({ entryTypes: ["longtask"] });
      debugLog("diag", "long task observer attached");
    } catch (error) {
      debugWarn("diag", "failed to attach long task observer", {
        message: String(error),
      });
    }
  }
}

setupDiagnostics();

function RootApp() {
  const { isAuthenticated, login } = useAuth();

  if (!isAuthenticated) {
    return <LoginForm onSubmit={login} />;
  }

  return <App />;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <AuthProvider>
      <QueryClientProvider client={queryClient}>
        <RootApp />
      </QueryClientProvider>
    </AuthProvider>
  </StrictMode>,
);