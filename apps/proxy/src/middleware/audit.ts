import { getSupabase } from '../lib/supabase';
import { ClassificationResult } from './classify';
import { logger } from './logger';
import { sendWebhookAlert, getAlertConfig } from '../lib/alerts-registry';
import { redactString } from '../detectors/pii-detector';

export interface AuditEntry {
  id?: string;
  orgId: string;
  agentId?: string;
  agentName: string;
  actionType: 'api_call' | 'llm_call' | 'db_query' | 'file_write' | 'unknown';
  targetUrl: string;
  method: string;
  requestPayloadPreview: string;
  classification: ClassificationResult;
  blocked: boolean;
  latencyMs: number;
  responseStatus?: number;
  createdAt?: string;
}

const inMemoryLogs: AuditEntry[] = [];

export function getInMemoryLogs(): AuditEntry[] {
  return inMemoryLogs;
}

export function clearInMemoryLogs(): void {
  inMemoryLogs.length = 0;
}

export function getInMemoryStats() {
  const total = inMemoryLogs.length;
  const blocked = inMemoryLogs.filter((l) => l.blocked).length;
  const redacted = inMemoryLogs.filter((l) => !l.blocked && (l.classification.redactedCount ?? 0) > 0).length;
  const suspicious = inMemoryLogs.filter(
    (l) => !l.blocked && l.classification.threatLevel === 'suspicious' && !(l.classification.redactedCount ?? 0)
  ).length;
  const safe = total - blocked - suspicious - redacted;
  const blockRate = total > 0 ? Math.round((blocked / total) * 100) : 0;
  const avgLatencyMs =
    total > 0
      ? Math.round((inMemoryLogs.reduce((sum, l) => sum + (l.latencyMs || 0), 0) / total) * 10) / 10
      : 0;
  const threatBreakdownMap: Record<string, number> = {};
  for (const log of inMemoryLogs) {
    if (log.classification.threatType) {
      const key = log.classification.threatType;
      threatBreakdownMap[key] = (threatBreakdownMap[key] || 0) + 1;
    }
  }
  const threatBreakdown = Object.entries(threatBreakdownMap)
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count);

  return {
    total,
    blocked,
    redacted,
    suspicious,
    safe,
    blockRate,
    avgLatencyMs,
    threatBreakdown,
  };
}

export async function writeAuditLog(entry: AuditEntry): Promise<void> {
  // Scrub PII/secrets out of stored forensic previews so audit logs never leak sensitive values
  const safePreview = redactString(entry.requestPayloadPreview || '').text.slice(0, 1000);
  const fullEntry: AuditEntry = {
    ...entry,
    id: entry.id || `evt_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    requestPayloadPreview: safePreview,
    createdAt: new Date().toISOString(),
  };

  inMemoryLogs.unshift(fullEntry);
  if (inMemoryLogs.length > 300) inMemoryLogs.pop();

  try {
    const supabase = getSupabase();
    if (supabase) {
      const { error } = await supabase.from('audit_logs').insert({
        org_id: entry.orgId,
        agent_id: entry.agentId || null,
        agent_name: entry.agentName,
        action_type: entry.actionType,
        target_url: entry.targetUrl,
        method: entry.method,
        request_payload_preview: safePreview,
        threat_level: entry.classification.threatLevel,
        threat_type: entry.classification.threatType,
        threat_reason: entry.classification.threatReason,
        confidence_score: entry.classification.confidenceScore,
        blocked: entry.blocked,
        latency_ms: Math.round(entry.latencyMs),
        response_status: entry.responseStatus || null,
      });

      if (error) {
        logger.error('Failed to write audit log to Supabase:', error);
      }
    }

    const config = getAlertConfig();
    const shouldAlertBlock = entry.blocked && config.notifyOnBlock;
    const shouldAlertSuspicious =
      !entry.blocked && entry.classification.threatLevel === 'suspicious' && config.notifyOnSuspicious;

    if (shouldAlertBlock || shouldAlertSuspicious) {
      await sendWebhookAlert({
        title: entry.blocked ? `Threat Blocked on ${entry.agentName}` : `Suspicious Activity Flagged on ${entry.agentName}`,
        level: entry.blocked ? 'blocked' : 'suspicious',
        agentName: entry.agentName,
        threatType: entry.classification.threatType || undefined,
        reason: entry.classification.threatReason || undefined,
        url: entry.targetUrl,
        confidence: entry.classification.confidenceScore,
      });
    }
  } catch (err) {
    logger.error('Audit log write error:', err);
  }
}

export function inferActionType(targetUrl: string): AuditEntry['actionType'] {
  if (
    targetUrl.includes('openai.com') ||
    targetUrl.includes('anthropic.com') ||
    targetUrl.includes('gemini') ||
    targetUrl.includes('cohere') ||
    targetUrl.includes('mistral') ||
    targetUrl.includes('mock://')
  ) {
    return 'llm_call';
  }
  if (targetUrl.includes('supabase') || targetUrl.includes('postgres') || targetUrl.includes('mysql')) {
    return 'db_query';
  }
  return 'api_call';
}
