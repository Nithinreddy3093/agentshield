/**
 * Sliding Window Runaway Loop Detector
 * Detects agents repeating the exact same calls or firing bursts of requests in a tight loop.
 */

interface CallRecord {
  timestamp: number;
  hash: string;
}

const AGENT_CALL_HISTORY = new Map<string, CallRecord[]>();

// Max calls permitted in a 60-second window before considered a runaway loop
export const MAX_CALLS_PER_MINUTE = 60;
// Max identical repeated payloads permitted in a 30-second window (5th identical call is blocked)
export const MAX_IDENTICAL_CALLS = 4;

function simpleHash(str: string): string {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = (hash << 5) - hash + str.charCodeAt(i);
    hash |= 0;
  }
  return hash.toString();
}

export interface RunawayCheckResult {
  isRunaway: boolean;
  reason?: string;
  confidence?: number;
  recentCount?: number;
  identicalCount?: number;
}

export function checkRunawayLoop(agentName: string, payloadStr: string): RunawayCheckResult {
  const now = Date.now();
  const windowMs = 60 * 1000;
  const hash = simpleHash(payloadStr);

  const history = AGENT_CALL_HISTORY.get(agentName) || [];
  const activeRecords = history.filter((rec) => now - rec.timestamp < windowMs);

  // Check 1: Excessive rate (>= 60 calls in 1 minute)
  if (activeRecords.length >= MAX_CALLS_PER_MINUTE) {
    return {
      isRunaway: true,
      reason: `Agent '${agentName}' triggered runaway loop threshold (${activeRecords.length + 1} calls in 60s)`,
      confidence: 0.98,
      recentCount: activeRecords.length + 1,
    };
  }

  // Check 2: Repeated identical calls in 30s (blocks on call #5)
  const recentIdentical = activeRecords.filter(
    (rec) => now - rec.timestamp < 30 * 1000 && rec.hash === hash
  );

  if (recentIdentical.length >= MAX_IDENTICAL_CALLS) {
    return {
      isRunaway: true,
      reason: `Agent '${agentName}' stuck in recursive loop (identical call #${recentIdentical.length + 1} within 30s)`,
      confidence: 0.95,
      recentCount: activeRecords.length + 1,
      identicalCount: recentIdentical.length + 1,
    };
  }

  activeRecords.push({ timestamp: now, hash });
  AGENT_CALL_HISTORY.set(agentName, activeRecords);

  return {
    isRunaway: false,
    recentCount: activeRecords.length,
    identicalCount: recentIdentical.length + 1,
  };
}

export function resetAgentHistory(agentName?: string) {
  if (agentName) {
    AGENT_CALL_HISTORY.delete(agentName);
  } else {
    AGENT_CALL_HISTORY.clear();
  }
}
