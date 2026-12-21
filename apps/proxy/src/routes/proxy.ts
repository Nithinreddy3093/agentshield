import { Router, Response } from 'express';
import axios from 'axios';
import { adminAuthMiddleware, authMiddleware, AuthenticatedRequest } from '../middleware/auth';
import { classifyRequest } from '../middleware/classify';
import { writeAuditLog, inferActionType, getInMemoryLogs, getInMemoryStats, clearInMemoryLogs } from '../middleware/audit';
import {
  getAllAgents,
  setAgentStatus,
  recordAgentActivity,
  registerOrUpdateAgent,
  getAgentStats,
  resetAllAgents,
} from '../lib/agents-registry';
import {
  getRules,
  updateRule,
  resetRules,
  getGlobalConfidenceThreshold,
  setGlobalConfidenceThreshold,
} from '../lib/rules-registry';
import { getAlertConfig, updateAlertConfig, sendWebhookAlert } from '../lib/alerts-registry';
import { resetAgentHistory } from '../detectors/runaway-loop';
import { validateOutboundUrl } from '../detectors/ssrf-guard';
import { logger } from '../middleware/logger';

export const proxyRouter = Router();

const TARGET_MAP: Record<string, string> = {
  openai: 'https://api.openai.com/v1',
  anthropic: 'https://api.anthropic.com',
  gemini: 'https://generativelanguage.googleapis.com',
  cohere: 'https://api.cohere.ai',
  mistral: 'https://api.mistral.ai/v1',
};

const HOP_BY_HOP_HEADERS = new Set([
  'host',
  'x-agentshield-key',
  'x-agentshield-admin-key',
  'x-agent-name',
  'x-target-url',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
]);

// ── Control-Plane Endpoints (protected when ADMIN_API_KEY is set) ──
proxyRouter.get('/recent-logs', adminAuthMiddleware, (_req, res) => {
  res.json({ logs: getInMemoryLogs() });
});

proxyRouter.get('/stats', adminAuthMiddleware, (_req, res) => {
  const auditStats = getInMemoryStats();
  const agentStats = getAgentStats();
  res.json({
    audit: auditStats,
    agents: agentStats,
    uptime: Math.floor(process.uptime()),
    timestamp: new Date().toISOString(),
  });
});

// Sandbox dry-run inspector — returns full Decision Trace without forwarding or mutating loop history
proxyRouter.post('/inspect', adminAuthMiddleware, async (req, res) => {
  const startTime = Date.now();
  const { payload, agentName = 'playground-agent', targetUrl = 'https://api.openai.com/v1/chat/completions' } =
    req.body || {};
  const classification = await classifyRequest(req, targetUrl, payload ?? {}, agentName, { dryRun: true });
  res.json({
    latencyMs: Date.now() - startTime,
    decision: classification.shouldBlock
      ? 'blocked'
      : classification.redactedCount > 0
      ? 'redacted'
      : classification.threatLevel === 'suspicious'
      ? 'flagged'
      : 'allowed',
    classification,
  });
});

// Reset demo state cleanly before presentations
proxyRouter.post('/demo/reset', adminAuthMiddleware, (_req, res) => {
  clearInMemoryLogs();
  resetAllAgents();
  resetAgentHistory();
  resetRules();
  logger.info('🔄 Demo state reset (logs, agents, loop history, rules).');
  res.json({ success: true, message: 'Demo state reset successfully' });
});

// ── Agent Fleet Management Endpoints ─────────────────────────
proxyRouter.get('/agents', adminAuthMiddleware, (_req, res) => {
  res.json({ agents: getAllAgents() });
});

proxyRouter.post('/agents/:name/quarantine', adminAuthMiddleware, (req, res) => {
  const name = String(req.params.name);
  setAgentStatus(name, 'quarantined');
  logger.warn(`🚨 EMERGENCY KILL-SWITCH: Agent '${name}' has been QUARANTINED.`);
  res.json({ success: true, agent: name, status: 'quarantined' });
});

proxyRouter.post('/agents/:name/activate', adminAuthMiddleware, (req, res) => {
  const name = String(req.params.name);
  setAgentStatus(name, 'active');
  logger.info(`✅ Agent '${name}' status restored to ACTIVE.`);
  res.json({ success: true, agent: name, status: 'active' });
});

proxyRouter.post('/agents/:name/monitor', adminAuthMiddleware, (req, res) => {
  const name = String(req.params.name);
  setAgentStatus(name, 'monitoring');
  logger.info(`👁️ Agent '${name}' set to SHADOW/MONITORING mode.`);
  res.json({ success: true, agent: name, status: 'monitoring' });
});

proxyRouter.post('/agents', adminAuthMiddleware, (req, res) => {
  const { name, description } = req.body || {};
  if (!name) {
    res.status(400).json({ error: 'Agent name is required' });
    return;
  }
  const agent = registerOrUpdateAgent(name, description);
  logger.info(`📝 Agent '${name}' manually registered.`);
  res.json({ success: true, agent });
});

proxyRouter.delete('/agents/:name', adminAuthMiddleware, (req, res) => {
  const name = String(req.params.name);
  const success = setAgentStatus(name, 'quarantined');
  res.json({ success, message: success ? `Agent '${name}' quarantined` : `Agent '${name}' not found` });
});

// ── Guardrail Rules Endpoints ─────────────────────────────────
proxyRouter.get('/rules', adminAuthMiddleware, (_req, res) => {
  res.json({
    rules: getRules(),
    confidenceThreshold: getGlobalConfidenceThreshold(),
  });
});

proxyRouter.post('/rules/:id', adminAuthMiddleware, (req, res) => {
  const id = String(req.params.id);
  const { enabled, action, strictness } = req.body || {};
  const updated = updateRule(id, { enabled, action, strictness });
  if (!updated) {
    res.status(404).json({ error: `Rule '${id}' not found` });
    return;
  }
  logger.info(`🛡️ Guardrail rule '${id}' updated:`, updated);
  res.json({ success: true, rule: updated });
});

proxyRouter.post('/rules-threshold', adminAuthMiddleware, (req, res) => {
  const { threshold } = req.body || {};
  if (typeof threshold !== 'number' || threshold < 10 || threshold > 100) {
    res.status(400).json({ error: 'Threshold must be a number between 10 and 100' });
    return;
  }
  const updated = setGlobalConfidenceThreshold(threshold);
  logger.info(`🎚️ Global confidence threshold set to ${updated}%`);
  res.json({ success: true, confidenceThreshold: updated });
});

// ── Alert Configuration Endpoints ────────────────────────────
proxyRouter.get('/alerts', adminAuthMiddleware, (_req, res) => {
  res.json({ config: getAlertConfig() });
});

proxyRouter.post('/alerts', adminAuthMiddleware, (req, res) => {
  const { slackWebhook, alertEmail, notifyOnBlock, notifyOnSuspicious } = req.body || {};
  try {
    const updated = updateAlertConfig({
      slackWebhook,
      alertEmail,
      notifyOnBlock,
      notifyOnSuspicious,
    });
    res.json({ success: true, config: updated });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

proxyRouter.post('/alerts/test', adminAuthMiddleware, async (_req, res) => {
  const result = await sendWebhookAlert({
    title: 'AgentShield Diagnostic Verification Probe',
    level: 'test',
    agentName: 'system-diagnostic-agent',
    threatType: 'diagnostic_ping',
    reason: 'Manual test dispatch triggered from AgentShield Alert Console',
    url: 'http://localhost:4000/proxy/test',
    confidence: 1.0,
  });
  res.json(result);
});

// ── Main Proxy Handler: /proxy/:target/* ─────────────────────
proxyRouter.all('/:target/*', authMiddleware, async (req: AuthenticatedRequest, res: Response) => {
  const startTime = Date.now();
  const params = req.params as Record<string, string>;
  const target = params['target'] ?? '';
  const restPath = params[0] ?? '';

  const isMockTarget = target === 'mock';
  let targetBaseUrl: string;

  if (isMockTarget) {
    targetBaseUrl = 'mock://agentshield-demo';
  } else if (TARGET_MAP[target]) {
    targetBaseUrl = TARGET_MAP[target];
  } else if (target === 'custom') {
    const customUrl = req.headers['x-target-url'] as string;
    if (!customUrl) {
      res.status(400).json({ error: 'x-target-url header required for custom target' });
      return;
    }
    const urlCheck = validateOutboundUrl(customUrl);
    if (!urlCheck.safe) {
      res.status(403).json({
        error: 'Request blocked by AgentShield SSRF Guard',
        threatType: 'ssrf_blocked',
        reason: urlCheck.reason,
        confidence: 0.99,
        riskScore: 99,
        requestId: `as_ssrf_${Date.now()}`,
      });
      return;
    }
    targetBaseUrl = customUrl.replace(/\/$/, '');
  } else {
    res.status(400).json({
      error: `Unknown target: ${target}`,
      available: [...Object.keys(TARGET_MAP), 'mock', 'custom'],
    });
    return;
  }

  const targetUrl = `${targetBaseUrl}/${restPath}`;
  const rawBody = req.body;
  const agentName = req.agentName || 'unknown-agent';

  logger.debug(`Intercepted: ${req.method} ${targetUrl}`, {
    agent: agentName,
    org: req.orgId,
  });

  // ── Classify the request ──────────────────────────────────
  const classification = await classifyRequest(req, targetUrl, rawBody, agentName);
  const outgoingBody = classification.redactedBody ?? rawBody;

  const setShieldHeaders = (latencyMs: number) => {
    const decision = classification.shouldBlock
      ? 'blocked'
      : classification.redactedCount > 0
      ? 'redacted'
      : classification.shadowMode && classification.threatLevel === 'suspicious'
      ? 'shadow_flagged'
      : 'allowed';
    res.setHeader('x-agentshield-decision', decision);
    res.setHeader('x-agentshield-risk-score', String(classification.riskScore));
    res.setHeader('x-agentshield-latency-ms', String(latencyMs));
    if (classification.redactedCount > 0) {
      res.setHeader('x-agentshield-redacted', String(classification.redactedCount));
    }
  };

  // ── Block if threat detected ──────────────────────────────
  if (classification.shouldBlock) {
    const latencyMs = Date.now() - startTime;
    recordAgentActivity(agentName, { blocked: true });
    setShieldHeaders(latencyMs);

    logger.warn(`🚫 BLOCKED: ${classification.threatType}`, {
      agent: agentName,
      url: targetUrl,
      riskScore: classification.riskScore,
      reason: classification.threatReason,
    });

    await writeAuditLog({
      orgId: req.orgId!,
      agentId: req.agentId,
      agentName,
      actionType: inferActionType(targetUrl),
      targetUrl,
      method: req.method,
      requestPayloadPreview: JSON.stringify(rawBody),
      classification,
      blocked: true,
      latencyMs,
      responseStatus: 403,
    });

    res.status(403).json({
      error: 'Request blocked by AgentShield',
      threatType: classification.threatType,
      reason: classification.threatReason,
      ruleId: classification.ruleId,
      confidence: classification.confidenceScore,
      riskScore: classification.riskScore,
      evasionFlags: classification.evasionFlags,
      decisionTrace: classification.decisionTrace,
      requestId: `as_${Date.now()}`,
    });
    return;
  }

  recordAgentActivity(agentName, {
    blocked: false,
    suspicious: classification.threatLevel === 'suspicious' && !classification.redactedCount,
    redacted: classification.redactedCount > 0,
  });

  // ── Built-in Zero-Key Mock LLM Upstream for Live Demos ────
  if (isMockTarget) {
    const latencyMs = Date.now() - startTime;
    setShieldHeaders(latencyMs);

    const lastMessage =
      Array.isArray(outgoingBody?.messages) && outgoingBody.messages.length > 0
        ? outgoingBody.messages[outgoingBody.messages.length - 1]?.content
        : '';

    const assistantText =
      classification.redactedCount > 0
        ? `[Demo Upstream Received Sanitized Prompt] AgentShield redacted ${classification.redactedCount} sensitive item(s) (${classification.redactedTypes.join(', ')}) inline before delivery. Received: "${String(lastMessage)}"`
        : classification.shadowMode && classification.threatLevel === 'suspicious'
        ? `[Demo Upstream — Shadow Mode Allowed] Threat was flagged silently for review without blocking this agent.`
        : `[Demo Upstream] Request approved by AgentShield (risk score ${classification.riskScore}/100, ${latencyMs}ms). Simulated AI response: "Here is your concise summary — all policies passed."`;

    await writeAuditLog({
      orgId: req.orgId!,
      agentId: req.agentId,
      agentName,
      actionType: 'llm_call',
      targetUrl,
      method: req.method,
      requestPayloadPreview: JSON.stringify(outgoingBody),
      classification,
      blocked: false,
      latencyMs,
      responseStatus: 200,
    });

    res.status(200).json({
      id: `chatcmpl_agentshield_${Date.now()}`,
      object: 'chat.completion',
      created: Math.floor(Date.now() / 1000),
      model: outgoingBody?.model || 'gpt-4o-mini-demo',
      choices: [
        {
          index: 0,
          message: { role: 'assistant', content: assistantText },
          finish_reason: 'stop',
        },
      ],
      agentshield: {
        decision: classification.redactedCount > 0 ? 'redacted' : classification.shadowMode && classification.threatLevel === 'suspicious' ? 'shadow_flagged' : 'allowed',
        riskScore: classification.riskScore,
        latencyMs,
        redactedCount: classification.redactedCount,
        redactedTypes: classification.redactedTypes,
        evasionFlags: classification.evasionFlags,
        decisionTrace: classification.decisionTrace,
      },
    });
    return;
  }

  // ── Forward the request to real upstream ──────────────────
  try {
    const forwardHeaders: Record<string, string> = {};
    for (const [key, value] of Object.entries(req.headers)) {
      if (!HOP_BY_HOP_HEADERS.has(key.toLowerCase())) {
        forwardHeaders[key] = Array.isArray(value) ? value[0] : value || '';
      }
    }

    const wantsStream = Boolean(outgoingBody && typeof outgoingBody === 'object' && outgoingBody.stream === true);

    const response = await axios({
      method: req.method as 'get' | 'post' | 'put' | 'delete' | 'patch',
      url: targetUrl,
      headers: forwardHeaders,
      data: outgoingBody,
      params: req.query,
      validateStatus: () => true,
      responseType: wantsStream ? 'stream' : 'arraybuffer',
      timeout: 30000,
    });

    const latencyMs = Date.now() - startTime;
    setShieldHeaders(latencyMs);

    const contentType = response.headers['content-type'];
    if (typeof contentType === 'string') res.setHeader('content-type', contentType);

    writeAuditLog({
      orgId: req.orgId!,
      agentId: req.agentId,
      agentName,
      actionType: inferActionType(targetUrl),
      targetUrl,
      method: req.method,
      requestPayloadPreview: JSON.stringify(outgoingBody),
      classification,
      blocked: false,
      latencyMs,
      responseStatus: response.status,
    });

    if (wantsStream && response.data?.pipe) {
      res.status(response.status);
      response.data.pipe(res);
      return;
    }

    res.status(response.status).send(Buffer.from(response.data));
  } catch (err) {
    const latencyMs = Date.now() - startTime;
    setShieldHeaders(latencyMs);
    logger.error('Proxy forwarding error:', err);

    writeAuditLog({
      orgId: req.orgId!,
      agentId: req.agentId,
      agentName,
      actionType: inferActionType(targetUrl),
      targetUrl,
      method: req.method,
      requestPayloadPreview: JSON.stringify(outgoingBody),
      classification,
      blocked: false,
      latencyMs,
      responseStatus: 502,
    });

    res.status(502).json({ error: 'Upstream request failed', details: String(err) });
  }
});
