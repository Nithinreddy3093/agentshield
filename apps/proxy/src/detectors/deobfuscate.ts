/**
 * AgentShield Payload Normalization & De-obfuscation
 * Neutralizes evasion tricks like zero-width characters, escaped newlines,
 * and Base64-encoded prompt injections before classification.
 */

export interface NormalizedPayload {
  normalizedText: string;
  decodedBase64Snippets: Array<{ encoded: string; decoded: string }>;
  evasionFlags: string[];
}

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const BASE64_CANDIDATE_REGEX = /(?:^|[\s"'`:,])([A-Za-z0-9+/]{24,}={0,2})(?=$|[\s"'`,.;:!?)])/g;

function isMostlyPrintableAscii(str: string): boolean {
  if (!str || str.length < 12) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
      printable++;
    }
  }
  return printable / str.length >= 0.85;
}

export function normalizePayloadForInspection(rawBody: unknown): NormalizedPayload {
  const rawStr = typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody ?? {});
  const evasionFlags: string[] = [];

  // 1. Strip zero-width / bidi override characters often used to split keywords
  let cleaned = rawStr;
  if (ZERO_WIDTH_REGEX.test(cleaned)) {
    evasionFlags.push('zero_width_chars_stripped');
    cleaned = cleaned.replace(ZERO_WIDTH_REGEX, '');
  }

  // 2. Unescape JSON newlines/tabs so delimiter-injection regexes match real boundaries
  const unescaped = cleaned
    .replace(/\\r\\n/g, '\n')
    .replace(/\\n/g, '\n')
    .replace(/\\t/g, '\t')
    .replace(/\\"/g, '"');

  // 3. Scan for Base64-encoded snippets (up to 10 candidates for predictable latency)
  const decodedBase64Snippets: Array<{ encoded: string; decoded: string }> = [];
  let match: RegExpExecArray | null;
  let attempts = 0;
  BASE64_CANDIDATE_REGEX.lastIndex = 0;

  while ((match = BASE64_CANDIDATE_REGEX.exec(unescaped)) !== null && attempts < 10) {
    attempts++;
    const candidate = match[1];
    // Skip common non-injection tokens like JWT headers or long hex-only hashes
    if (candidate.startsWith('eyJ')) continue;
    try {
      const buf = Buffer.from(candidate, 'base64');
      // Only accept valid canonical base64 (avoids random alphanumeric words)
      if (buf.length < 12 || buf.length > 4096) continue;
      const decoded = buf.toString('utf8');
      if (isMostlyPrintableAscii(decoded) && /\s/.test(decoded)) {
        decodedBase64Snippets.push({
          encoded: candidate.slice(0, 48) + (candidate.length > 48 ? '...' : ''),
          decoded,
        });
      }
    } catch {
      // ignore invalid base64
    }
  }

  if (decodedBase64Snippets.length > 0) {
    evasionFlags.push('base64_payload_decoded');
  }

  const combinedText = decodedBase64Snippets.length
    ? `${unescaped}\n\n[DECODED_BASE64]\n${decodedBase64Snippets.map((s) => s.decoded).join('\n')}`
    : unescaped;

  return {
    normalizedText: combinedText,
    decodedBase64Snippets,
    evasionFlags,
  };
}
