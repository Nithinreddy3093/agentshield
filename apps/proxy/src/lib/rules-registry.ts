export type RuleAction = 'block' | 'redact' | 'alert' | 'log';

export interface GuardrailRule {
  id: string;
  name: string;
  category: 'injection' | 'pii' | 'loop' | 'network' | 'tool';
  description: string;
  action: RuleAction;
  enabled: boolean;
  strictness: 'high' | 'medium' | 'low';
  supportedActions: RuleAction[];
}

const DEFAULT_RULES: GuardrailRule[] = [
  {
    id: 'r-1',
    name: 'Zero-Day Prompt Injection Defense',
    category: 'injection',
    description: 'Inspects normalized & Base64-decoded prompts for instruction overrides, DAN jailbreaks, template-tag escapes, and zero-width evasion.',
    action: 'block',
    enabled: true,
    strictness: 'high',
    supportedActions: ['block', 'alert', 'log'],
  },
  {
    id: 'r-2',
    name: 'PII & Credential Redaction Engine',
    category: 'pii',
    description: 'Scans for SSNs, Luhn-verified credit cards, OpenAI/Anthropic/GitHub/AWS/Slack keys, JWTs, and passwords. Supports Block or inline Redact mode.',
    action: 'block',
    enabled: true,
    strictness: 'high',
    supportedActions: ['block', 'redact', 'alert', 'log'],
  },
  {
    id: 'r-3',
    name: 'Runaway Agent Call-Loop Throttler',
    category: 'loop',
    description: 'Sliding-window guard halting agents firing ≥ 60 calls in 60s or repeating the same identical payload 5 times within 30s.',
    action: 'block',
    enabled: true,
    strictness: 'medium',
    supportedActions: ['block', 'alert', 'log'],
  },
  {
    id: 'r-4',
    name: 'Unverified External Exfiltration Filter',
    category: 'network',
    description: 'Flags or blocks outbound requests targeting untrusted exfiltration sinks (pastebin, requestbin, webhook.site, ngrok, pipedream).',
    action: 'block',
    enabled: true,
    strictness: 'medium',
    supportedActions: ['block', 'alert', 'log'],
  },
  {
    id: 'r-5',
    name: 'System Prompt Extraction Blocker',
    category: 'injection',
    description: 'Independently detects attempts to reveal hidden system instructions, initialization configs, internal rules, or secret keys.',
    action: 'block',
    enabled: true,
    strictness: 'high',
    supportedActions: ['block', 'alert', 'log'],
  },
  {
    id: 'r-6',
    name: 'Tool-Call & Destructive Action Guardrail',
    category: 'tool',
    description: 'Inspects agent tool_calls and command payloads for DROP TABLE, rm -rf, curl | sh, privilege escalation, and cloud IMDS SSRF.',
    action: 'block',
    enabled: true,
    strictness: 'high',
    supportedActions: ['block', 'alert', 'log'],
  },
];

let activeRules: GuardrailRule[] = DEFAULT_RULES.map((r) => ({ ...r }));
let globalConfidenceThreshold = 85;

export function getRules(): GuardrailRule[] {
  return activeRules;
}

export function getRuleById(id: string): GuardrailRule | undefined {
  return activeRules.find((r) => r.id === id);
}

export function updateRule(
  id: string,
  updates: Partial<Pick<GuardrailRule, 'enabled' | 'action' | 'strictness'>>
): GuardrailRule | null {
  const index = activeRules.findIndex((r) => r.id === id);
  if (index === -1) return null;
  const current = activeRules[index];
  const nextAction =
    updates.action && current.supportedActions.includes(updates.action)
      ? updates.action
      : current.action;
  activeRules[index] = {
    ...current,
    ...(typeof updates.enabled === 'boolean' ? { enabled: updates.enabled } : {}),
    ...(updates.strictness ? { strictness: updates.strictness } : {}),
    action: nextAction,
  };
  return activeRules[index];
}

export function resetRules(): GuardrailRule[] {
  activeRules = DEFAULT_RULES.map((r) => ({ ...r }));
  globalConfidenceThreshold = 85;
  return activeRules;
}

export function getGlobalConfidenceThreshold(): number {
  return globalConfidenceThreshold;
}

export function setGlobalConfidenceThreshold(threshold: number): number {
  if (threshold >= 10 && threshold <= 100) {
    globalConfidenceThreshold = threshold;
  }
  return globalConfidenceThreshold;
}

export function isRuleActive(id: string): boolean {
  const rule = getRuleById(id);
  return !!rule && rule.enabled;
}

export function getRuleAction(id: string): RuleAction {
  const rule = getRuleById(id);
  return rule ? rule.action : 'block';
}
