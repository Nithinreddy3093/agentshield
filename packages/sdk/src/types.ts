export interface AgentShieldConfig {
  /**
   * Your AgentShield API Key (defaults to process.env.AGENTSHIELD_API_KEY)
   */
  apiKey?: string;

  /**
   * The registered name of this AI agent (e.g. 'customer-support-bot')
   */
  agentName: string;

  /**
   * AgentShield Proxy URL (defaults to http://localhost:4000 or process.env.AGENTSHIELD_PROXY_URL)
   */
  proxyUrl?: string;

  /**
   * Target provider ('openai' | 'anthropic' | 'gemini' | 'mock' | 'custom')
   */
  provider?: 'openai' | 'anthropic' | 'gemini' | 'mock' | 'custom';

  /**
   * Custom target URL if provider is 'custom'
   */
  customTargetUrl?: string;

  /**
   * If true, throws an error when a threat is blocked. Defaults to true.
   */
  throwOnBlock?: boolean;
}

export interface TraceStep {
  detector: string;
  ruleId: string;
  verdict: 'pass' | 'flag' | 'block' | 'redact' | 'skip';
  durationMs: number;
  detail: string;
}

export interface SecurityCheckResult {
  blocked: boolean;
  threatType?: string;
  reason?: string;
  ruleId?: string;
  confidence?: number;
  riskScore?: number;
  evasionFlags?: string[];
  decisionTrace?: TraceStep[];
  requestId?: string;
}

export interface ShieldedRequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  path: string;
  data?: unknown;
  params?: Record<string, string | number | boolean>;
  headers?: Record<string, string>;
}
