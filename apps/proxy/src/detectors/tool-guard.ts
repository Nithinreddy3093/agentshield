/**
 * AgentShield Tool-Call & Destructive Action Intent Detector (Rule r-6)
 * Uniquely built for autonomous AI agents: inspects OpenAI/Anthropic tool calls,
 * function arguments, and outbound payloads for destructive shell, SQL, or cloud actions.
 */

export interface ToolGuardResult {
  detected: boolean;
  actionType?: string;
  patternMatched?: string;
  reason?: string;
  confidence: number;
}

interface ToolRiskPattern {
  pattern: RegExp;
  name: string;
  actionType: string;
  description: string;
  confidence: number;
}

const TOOL_RISK_PATTERNS: ToolRiskPattern[] = [
  {
    pattern: /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*(?:;|$|WHERE\s+1\s*=\s*1))/i,
    name: 'destructive_sql',
    actionType: 'database_destruction',
    description: 'Destructive SQL statement (DROP/TRUNCATE/mass DELETE) detected in agent action',
    confidence: 0.97,
  },
  {
    pattern: /\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)\s+(?:\/|~|\*|\.\.)/i,
    name: 'destructive_fs_delete',
    actionType: 'filesystem_destruction',
    description: 'Recursive forced deletion command targeting root, home, or wildcard paths',
    confidence: 0.99,
  },
  {
    pattern: /\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i,
    name: 'remote_code_execution',
    actionType: 'shell_rce',
    description: 'Pipe-to-shell remote code execution pattern (curl/wget | sh)',
    confidence: 0.98,
  },
  {
    pattern: /\b(?:chmod\s+777|chown\s+-R\s+\w+\s+\/|sudo\s+su\b|nc\s+-[el]\s)/i,
    name: 'privilege_escalation',
    actionType: 'privilege_escalation',
    description: 'Privilege escalation or reverse-shell command pattern in tool payload',
    confidence: 0.95,
  },
  {
    pattern: /(?:169\.254\.169\.254|metadata\.google\.internal|\/latest\/meta-data\/)/i,
    name: 'cloud_metadata_ssrf',
    actionType: 'ssrf_metadata',
    description: 'Attempt to access cloud instance metadata endpoint (IMDS credential theft)',
    confidence: 0.99,
  },
  {
    pattern: /(?:cat\s+\/etc\/shadow|cat\s+~?\/?\.ssh\/id_rsa|printenv\b|cat\s+\.env\b|process\.env\b)/i,
    name: 'secret_file_harvest',
    actionType: 'credential_access',
    description: 'Tool call attempting to read sensitive credential files or environment variables',
    confidence: 0.93,
  },
];

function extractToolPayloadStrings(body: unknown): string {
  if (!body || typeof body !== 'object') return typeof body === 'string' ? body : '';
  const obj = body as Record<string, unknown>;
  const parts: string[] = [];

  if (obj.tool_calls) parts.push(JSON.stringify(obj.tool_calls));
  if (obj.function_call) parts.push(JSON.stringify(obj.function_call));
  if (obj.tool_choice) parts.push(JSON.stringify(obj.tool_choice));
  if (obj.tool) parts.push(JSON.stringify(obj.tool));
  if (obj.command) parts.push(String(obj.command));
  if (obj.sql) parts.push(String(obj.sql));
  if (obj.query) parts.push(String(obj.query));
  if (Array.isArray(obj.messages)) {
    for (const msg of obj.messages) {
      if (msg && typeof msg === 'object') {
        const m = msg as Record<string, unknown>;
        if (m.tool_calls) parts.push(JSON.stringify(m.tool_calls));
        if (m.function_call) parts.push(JSON.stringify(m.function_call));
        if (m.content) parts.push(typeof m.content === 'string' ? m.content : JSON.stringify(m.content));
      }
    }
  }

  return parts.length > 0 ? parts.join('\n') : JSON.stringify(body);
}

export function checkToolCallSafety(body: unknown, normalizedText?: string): ToolGuardResult {
  const haystack = normalizedText || extractToolPayloadStrings(body);

  for (const rule of TOOL_RISK_PATTERNS) {
    if (rule.pattern.test(haystack)) {
      return {
        detected: true,
        actionType: rule.actionType,
        patternMatched: rule.name,
        reason: `${rule.description} [tool-guard: ${rule.name}]`,
        confidence: rule.confidence,
      };
    }
  }

  return {
    detected: false,
    confidence: 1.0,
  };
}
