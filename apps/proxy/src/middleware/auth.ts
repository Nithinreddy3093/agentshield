import { Request, Response, NextFunction } from 'express';
import { getSupabase } from '../lib/supabase';
import { isAgentQuarantined, recordAgentActivity, registerOrUpdateAgent } from '../lib/agents-registry';
import { writeAuditLog, inferActionType } from './audit';

export interface AuthenticatedRequest extends Request {
  orgId?: string;
  agentId?: string;
  agentName?: string;
}

/**
 * Optional control-plane authentication.
 * Set ADMIN_API_KEY in apps/proxy/.env to protect dashboard/admin endpoints in production.
 * Leave unset for zero-config local demos.
 */
export function adminAuthMiddleware(req: Request, res: Response, next: NextFunction): void {
  const configuredAdminKey = process.env.ADMIN_API_KEY;
  if (!configuredAdminKey) {
    next();
    return;
  }

  const provided =
    (req.headers['x-agentshield-admin-key'] as string) ||
    (req.headers['authorization']?.replace(/^Bearer\s+/i, '') ?? '');

  if (!provided || provided !== configuredAdminKey) {
    res.status(401).json({
      error: 'Unauthorized admin request',
      hint: 'Provide x-agentshield-admin-key matching ADMIN_API_KEY',
    });
    return;
  }

  next();
}

export async function authMiddleware(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const apiKey = req.headers['x-agentshield-key'] as string;

  if (!apiKey) {
    res.status(401).json({
      error: 'Missing API key',
      hint: 'Add header: x-agentshield-key: your_api_key',
    });
    return;
  }

  const agentName = (req.headers['x-agent-name'] as string) || 'unknown-agent';
  const supabase = getSupabase();
  const isProd = process.env.NODE_ENV === 'production';

  let org: { id: string; name: string; plan: string } | null = null;
  const allowDemoBypass = !supabase || (!isProd && (apiKey === 'as_demo_key' || apiKey === 'demo'));

  if (allowDemoBypass && (!supabase || apiKey === 'as_demo_key' || apiKey === 'demo')) {
    org = { id: '00000000-0000-0000-0000-000000000001', name: 'Demo Organization', plan: 'pro' };
  } else if (supabase) {
    const { data, error } = await supabase
      .from('organizations')
      .select('id, name, plan')
      .eq('api_key', apiKey)
      .single();

    if (error || !data) {
      res.status(401).json({ error: 'Invalid API key' });
      return;
    }
    org = data;
  } else {
    res.status(401).json({ error: 'Invalid API key' });
    return;
  }

  req.orgId = org.id;
  req.agentName = agentName;

  // Emergency Kill-Switch Check — now recorded in audit log & agent metrics!
  if (isAgentQuarantined(agentName)) {
    const targetUrl = req.originalUrl;
    recordAgentActivity(agentName, { blocked: true });
    await writeAuditLog({
      orgId: org.id,
      agentName,
      actionType: inferActionType(targetUrl),
      targetUrl,
      method: req.method,
      requestPayloadPreview: JSON.stringify(req.body || {}),
      classification: {
        threatLevel: 'blocked',
        threatType: 'agent_quarantined',
        threatReason: 'Administrative emergency kill-switch is active for this agent.',
        confidenceScore: 1.0,
        riskScore: 100,
        shouldBlock: true,
        ruleId: 'kill-switch',
        evasionFlags: [],
        decisionTrace: [
          {
            detector: 'Emergency Kill-Switch',
            ruleId: 'kill-switch',
            verdict: 'block',
            durationMs: 0.02,
            detail: `Agent '${agentName}' is quarantined; request dropped before inspection.`,
          },
        ],
        redactedCount: 0,
        redactedTypes: [],
      },
      blocked: true,
      latencyMs: 1,
      responseStatus: 403,
    });

    res.status(403).json({
      error: `Agent '${agentName}' is currently QUARANTINED by the security team.`,
      threatType: 'agent_quarantined',
      reason: 'Administrative emergency kill-switch is active for this agent.',
      confidence: 1.0,
      riskScore: 100,
      requestId: `as_killswitch_${Date.now()}`,
      decisionTrace: [
        {
          detector: 'Emergency Kill-Switch',
          ruleId: 'kill-switch',
          verdict: 'block',
          durationMs: 0.02,
          detail: `Agent '${agentName}' is quarantined.`,
        },
      ],
    });
    return;
  }

  registerOrUpdateAgent(agentName);

  if (supabase && agentName) {
    const { data: existingAgent } = await supabase
      .from('agents')
      .select('id')
      .eq('org_id', org.id)
      .eq('name', agentName)
      .single();

    if (existingAgent) {
      req.agentId = existingAgent.id;
    } else {
      const { data: newAgent } = await supabase
        .from('agents')
        .insert({ org_id: org.id, name: agentName, status: 'active' })
        .select('id')
        .single();
      req.agentId = newAgent?.id;
    }
  }

  next();
}
