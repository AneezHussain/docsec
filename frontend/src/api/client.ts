import axios from "axios";
import { debugLog, debugWarn, isDebugEnabled } from "../utils/debug";

declare module "axios" {
  export interface AxiosRequestConfig {
    __startedAt?: number;
  }

  export interface InternalAxiosRequestConfig {
    __startedAt?: number;
  }
}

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
  config.__startedAt = performance.now();
  if (isDebugEnabled()) {
    debugLog("api", "request", {
      method: config.method,
      url: config.url,
      baseURL: config.baseURL,
      params: config.params,
      timeout: config.timeout,
    });
  }

  const token = tokenProvider?.();
  if (token) {
    config.headers = config.headers ?? {};
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => {
    const startedAt = response.config.__startedAt;
    const durationMs = typeof startedAt === "number" ? Math.round(performance.now() - startedAt) : undefined;
    if (isDebugEnabled()) {
      debugLog("api", "response", {
        method: response.config.method,
        url: response.config.url,
        status: response.status,
        durationMs,
      });
    }
    return response;
  },
  (error) => {
    const startedAt = error?.config?.__startedAt;
    const durationMs = typeof startedAt === "number" ? Math.round(performance.now() - startedAt) : undefined;
    if (isDebugEnabled()) {
      debugWarn("api", "error", {
        method: error?.config?.method,
        url: error?.config?.url,
        status: error?.response?.status,
        code: error?.code,
        message: error?.message,
        durationMs,
      });
    }

    if (error?.response?.status === 401 && !String(error?.config?.url ?? "").includes("/api/auth/login")) {
      unauthorizedHandler?.();
    }
    return Promise.reject(error);
  },
);

prom.interceptors.request.use((config) => {
  config.__startedAt = performance.now();
  if (isDebugEnabled()) {
    debugLog("prom", "request", {
      method: config.method,
      url: config.url,
      params: config.params,
      timeout: config.timeout,
    });
  }
  return config;
});

prom.interceptors.response.use(
  (response) => {
    const startedAt = response.config.__startedAt;
    const durationMs = typeof startedAt === "number" ? Math.round(performance.now() - startedAt) : undefined;
    if (isDebugEnabled()) {
      debugLog("prom", "response", {
        method: response.config.method,
        url: response.config.url,
        status: response.status,
        durationMs,
      });
    }
    return response;
  },
  (error) => {
    const startedAt = error?.config?.__startedAt;
    const durationMs = typeof startedAt === "number" ? Math.round(performance.now() - startedAt) : undefined;
    if (isDebugEnabled()) {
      debugWarn("prom", "error", {
        method: error?.config?.method,
        url: error?.config?.url,
        status: error?.response?.status,
        code: error?.code,
        message: error?.message,
        durationMs,
      });
    }
    return Promise.reject(error);
  },
);
