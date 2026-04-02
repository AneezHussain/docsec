import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "./index.css";
import App from "./App";
import { LoginForm } from "./components/LoginForm";
import { AuthProvider, useAuth } from "./auth/AuthContext";

const queryClient = new QueryClient();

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