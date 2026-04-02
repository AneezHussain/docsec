import axios from "axios";

let tokenProvider: (() => string | null) | null = null;
let unauthorizedHandler: (() => void) | null = null;

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL ?? "",
  timeout: 30000,
});

export const prom = axios.create({
  baseURL: import.meta.env.VITE_PROM_BASE_URL ?? "/prometheus",
  timeout: 30000,
});

export function registerTokenProvider(provider: () => string | null) {
  tokenProvider = provider;
}

export function registerUnauthorizedHandler(handler: () => void) {
  unauthorizedHandler = handler;
}

api.interceptors.request.use((config) => {
  const token = tokenProvider?.();
  if (token) {
    config.headers = config.headers ?? {};
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error?.response?.status === 401 && !String(error?.config?.url ?? "").includes("/api/auth/login")) {
      unauthorizedHandler?.();
    }
    return Promise.reject(error);
  },
);
