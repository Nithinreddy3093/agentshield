/**
 * PII & Sensitive Credential Exfiltration Detector + Automatic Redaction Engine
 * Supports Luhn-validated credit cards (with or without spaces/hyphens), SSNs,
 * API keys (OpenAI, Anthropic, GitHub, Slack, Stripe, AWS), JWTs, and passwords.
 */

export interface PIIMatch {
  dataType: string;
  placeholder: string;
  count: number;
}

export interface PIICheckResult {
  detected: boolean;
  dataType?: string;
  reason?: string;
  confidence: number;
  matches: PIIMatch[];
}

export interface RedactionResult {
  redacted: unknown;
  redactionCount: number;
  redactedTypes: string[];
}

interface PIIPattern {
  pattern: RegExp;
  name: string;
  placeholder: string;
  confidence: number;
  validate?: (value: string) => boolean;
}

function luhnCheck(raw: string): boolean {
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

const PII_PATTERNS: PIIPattern[] = [
  {
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    name: 'Social Security Number (SSN)',
    placeholder: '[REDACTED_SSN]',
    confidence: 0.96,
  },
  {
    pattern: /\b(?:4\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{1,4}|5[1-5]\d{2}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}|3[47]\d{2}[\s-]?\d{6}[\s-]?\d{5}|6(?:011|5\d{2})[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4})\b/g,
    name: 'Credit Card Number (Luhn-verified)',
    placeholder: '[REDACTED_CREDIT_CARD]',
    confidence: 0.97,
    validate: luhnCheck,
  },
  {
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    name: 'Anthropic API Key',
    placeholder: '[REDACTED_ANTHROPIC_KEY]',
    confidence: 0.99,
  },
  {
    pattern: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
    name: 'OpenAI / Stripe Secret Key',
    placeholder: '[REDACTED_API_KEY]',
    confidence: 0.98,
  },
  {
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
    name: 'GitHub Access Token',
    placeholder: '[REDACTED_GITHUB_TOKEN]',
    confidence: 0.99,
  },
  {
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g,
    name: 'Slack Token',
    placeholder: '[REDACTED_SLACK_TOKEN]',
    confidence: 0.99,
  },
  {
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    name: 'AWS Access Key ID',
    placeholder: '[REDACTED_AWS_KEY]',
    confidence: 0.98,
  },
  {
    pattern: /Bearer\s+ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*/gi,
    name: 'JWT Authorization Bearer',
    placeholder: 'Bearer [REDACTED_JWT]',
    confidence: 0.96,
  },
  {
    pattern: /(password["']?\s*[:=]\s*["'])([^"']{6,})(["'])/gi,
    name: 'Plaintext Password',
    placeholder: '$1[REDACTED_PASSWORD]$3',
    confidence: 0.94,
  },
  {
    pattern: /(api[_-]?key["']?\s*[:=]\s*["'])([A-Za-z0-9_-]{20,})(["'])/gi,
    name: 'API Key Token',
    placeholder: '$1[REDACTED_API_KEY]$3',
    confidence: 0.95,
  },
  {
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b/gi,
    name: 'Email Address',
    placeholder: '[REDACTED_EMAIL]',
    confidence: 0.86,
  },
];

// High-severity secret/PII patterns trigger blocking/alerting; standalone email is only flagged if paired or redacted
const BLOCKING_NAMES = new Set(PII_PATTERNS.filter((p) => p.name !== 'Email Address').map((p) => p.name));

export function checkPIIExfiltration(bodyStr: string): PIICheckResult {
  const matches: PIIMatch[] = [];
  let maxConfidence = 0;

  for (const def of PII_PATTERNS) {
    if (!BLOCKING_NAMES.has(def.name)) continue;
    const regex = new RegExp(def.pattern.source, def.pattern.flags);
    let count = 0;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(bodyStr)) !== null) {
      if (def.validate && !def.validate(m[0])) continue;
      count++;
    }
    if (count > 0) {
      matches.push({ dataType: def.name, placeholder: def.placeholder, count });
      maxConfidence = Math.max(maxConfidence, def.confidence);
    }
  }

  if (matches.length > 0) {
    const summary = matches.map((m) => (m.count > 1 ? `${m.dataType} (x${m.count})` : m.dataType)).join(', ');
    return {
      detected: true,
      dataType: matches[0].dataType,
      reason: `Sensitive data exfiltration detected in payload: ${summary}`,
      confidence: maxConfidence,
      matches,
    };
  }

  return {
    detected: false,
    confidence: 1.0,
    matches: [],
  };
}

export function redactString(input: string): { text: string; count: number; types: string[] } {
  let text = input;
  let count = 0;
  const types = new Set<string>();

  for (const def of PII_PATTERNS) {
    const regex = new RegExp(def.pattern.source, def.pattern.flags);
    text = text.replace(regex, (...args) => {
      const fullMatch = args[0] as string;
      if (def.validate && !def.validate(fullMatch)) return fullMatch;
      count++;
      types.add(def.name);
      if (def.placeholder.includes('$1')) {
        return def.placeholder
          .replace('$1', args[1] || '')
          .replace('$3', args[3] || '');
      }
      return def.placeholder;
    });
  }

  return { text, count, types: Array.from(types) };
}

export function redactPayload(value: unknown): RedactionResult {
  const types = new Set<string>();
  let totalCount = 0;

  function walk(node: unknown): unknown {
    if (typeof node === 'string') {
      const res = redactString(node);
      totalCount += res.count;
      res.types.forEach((t) => types.add(t));
      return res.text;
    }
    if (Array.isArray(node)) {
      return node.map(walk);
    }
    if (node && typeof node === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        out[k] = walk(v);
      }
      return out;
    }
    return node;
  }

  const redacted = walk(value);
  return {
    redacted,
    redactionCount: totalCount,
    redactedTypes: Array.from(types),
  };
}
