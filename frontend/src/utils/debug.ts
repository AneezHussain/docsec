const TRUE_LIKE_VALUES = new Set(["1", "true", "yes", "on"]);

export function isDebugEnabled(): boolean {
  const raw = String(import.meta.env.VITE_DEBUG_UI ?? "").trim().toLowerCase();
  return TRUE_LIKE_VALUES.has(raw);
}

export function debugLog(scope: string, message: string, meta?: unknown): void {
  if (!isDebugEnabled()) {
    return;
  }

  const timestamp = new Date().toISOString();
  if (meta === undefined) {
    console.log(`[DocSec][${timestamp}][${scope}] ${message}`);
    return;
  }

  console.log(`[DocSec][${timestamp}][${scope}] ${message}`, meta);
}

export function debugWarn(scope: string, message: string, meta?: unknown): void {
  if (!isDebugEnabled()) {
    return;
  }

  const timestamp = new Date().toISOString();
  if (meta === undefined) {
    console.warn(`[DocSec][${timestamp}][${scope}] ${message}`);
    return;
  }

  console.warn(`[DocSec][${timestamp}][${scope}] ${message}`, meta);
}
