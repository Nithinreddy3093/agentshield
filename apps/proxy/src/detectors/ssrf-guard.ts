/**
 * SSRF Protection Helper
 * Blocks non-HTTP(S) schemes, localhost, link-local metadata endpoints, and RFC1918 private IPs
 * unless ALLOW_PRIVATE_TARGETS=true is explicitly set for local development.
 */

export interface UrlSafetyResult {
  safe: boolean;
  reason?: string;
}

const PRIVATE_IP_PATTERNS = [
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^0\./,
  /^::1$/,
  /^fc[0-9a-f]{2}:/i,
  /^fd[0-9a-f]{2}:/i,
  /^fe80:/i,
];

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.azure.com',
]);

export function validateOutboundUrl(rawUrl: string): UrlSafetyResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { safe: false, reason: 'Invalid URL format' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { safe: false, reason: `Disallowed URL protocol: ${parsed.protocol}` };
  }

  if (process.env.ALLOW_PRIVATE_TARGETS === 'true') {
    return { safe: true };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (BLOCKED_HOSTNAMES.has(host)) {
    return { safe: false, reason: `Blocked internal/metadata hostname: ${host}` };
  }

  for (const regex of PRIVATE_IP_PATTERNS) {
    if (regex.test(host)) {
      return { safe: false, reason: `Blocked private/link-local IP destination: ${host}` };
    }
  }

  return { safe: true };
}
