export interface RegisteredAgent {
  name: string;
  description: string;
  status: 'active' | 'quarantined' | 'monitoring';
  totalRequests: number;
  blockedRequests: number;
  suspiciousRequests: number;
  redactedRequests: number;
  trustScore: number; // 0 (untrusted) to 100 (clean)
  lastActive: string;
  registeredAt: string;
}

const AGENTS_STORE = new Map<string, RegisteredAgent>();

function computeTrustScore(agent: RegisteredAgent): number {
  if (agent.status === 'quarantined') return 0;
  if (agent.totalRequests === 0) return 100;
  const penalty =
    (agent.blockedRequests * 22 + agent.suspiciousRequests * 8 + agent.redactedRequests * 5) /
    Math.max(1, agent.totalRequests);
  return Math.max(5, Math.min(100, Math.round(100 - Math.min(95, penalty * 4))));
}

export function getAllAgents(): RegisteredAgent[] {
  return Array.from(AGENTS_STORE.values()).sort(
    (a, b) => new Date(b.lastActive).getTime() - new Date(a.lastActive).getTime()
  );
}

export function getAgent(name: string): RegisteredAgent | undefined {
  return AGENTS_STORE.get(name);
}

export function registerOrUpdateAgent(name: string, description?: string): RegisteredAgent {
  let agent = AGENTS_STORE.get(name);
  if (!agent) {
    agent = {
      name,
      description: description || 'Autonomous AI agent (auto-registered via proxy)',
      status: 'active',
      totalRequests: 0,
      blockedRequests: 0,
      suspiciousRequests: 0,
      redactedRequests: 0,
      trustScore: 100,
      lastActive: new Date().toISOString(),
      registeredAt: new Date().toISOString(),
    };
    AGENTS_STORE.set(name, agent);
  } else if (description && agent.description === 'Autonomous AI agent (auto-registered via proxy)') {
    agent.description = description;
    AGENTS_STORE.set(name, agent);
  }
  return agent;
}

export function recordAgentActivity(
  name: string,
  outcome: boolean | { blocked?: boolean; suspicious?: boolean; redacted?: boolean }
) {
  const agent = registerOrUpdateAgent(name);
  const flags = typeof outcome === 'boolean' ? { blocked: outcome } : outcome;
  agent.totalRequests += 1;
  if (flags.blocked) agent.blockedRequests += 1;
  if (flags.suspicious) agent.suspiciousRequests += 1;
  if (flags.redacted) agent.redactedRequests += 1;
  agent.lastActive = new Date().toISOString();
  agent.trustScore = computeTrustScore(agent);
  AGENTS_STORE.set(name, agent);
}

export function setAgentStatus(name: string, status: 'active' | 'quarantined' | 'monitoring'): boolean {
  const agent = registerOrUpdateAgent(name);
  agent.status = status;
  agent.trustScore = computeTrustScore(agent);
  AGENTS_STORE.set(name, agent);
  return true;
}

export function isAgentQuarantined(name: string): boolean {
  return AGENTS_STORE.get(name)?.status === 'quarantined';
}

export function isAgentMonitoring(name: string): boolean {
  return AGENTS_STORE.get(name)?.status === 'monitoring';
}

export function resetAllAgents(): void {
  AGENTS_STORE.clear();
}

export function getAgentStats() {
  const agents = getAllAgents();
  const avgTrustScore =
    agents.length > 0
      ? Math.round(agents.reduce((sum, a) => sum + a.trustScore, 0) / agents.length)
      : 100;
  return {
    total: agents.length,
    active: agents.filter((a) => a.status === 'active').length,
    quarantined: agents.filter((a) => a.status === 'quarantined').length,
    monitoring: agents.filter((a) => a.status === 'monitoring').length,
    avgTrustScore,
  };
}
