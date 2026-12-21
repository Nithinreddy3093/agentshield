export const PROXY_URL = (
  process.env.NEXT_PUBLIC_PROXY_URL || 'http://localhost:4000'
).replace(/\/$/, '');

// Same-origin Next.js server routes keep ADMIN_API_KEY and DEMO_ORG_API_KEY off the browser.
export const ADMIN_API_BASE = '/api/admin';
export const DEMO_API_URL = '/api/demo';
export const HEALTH_API_URL = '/api/health';

export function getAdminHeaders(extra?: Record<string, string>): Record<string, string> {
  return { ...extra };
}
