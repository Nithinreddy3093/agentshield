import axios from 'axios';
import { logger } from '../middleware/logger';
import { validateOutboundUrl } from '../detectors/ssrf-guard';

export interface AlertConfig {
  slackWebhook: string;
  alertEmail: string;
  notifyOnBlock: boolean;
  notifyOnSuspicious: boolean;
  lastUpdated: string;
}

let currentConfig: AlertConfig = {
  slackWebhook: process.env.SLACK_WEBHOOK_URL || '',
  alertEmail: process.env.ALERT_EMAIL_FROM || '',
  notifyOnBlock: true,
  notifyOnSuspicious: true,
  lastUpdated: new Date().toISOString(),
};

export function getAlertConfig(): AlertConfig {
  return currentConfig;
}

export function updateAlertConfig(updates: Partial<Omit<AlertConfig, 'lastUpdated'>>): AlertConfig {
  if (updates.slackWebhook && updates.slackWebhook.trim()) {
    const check = validateOutboundUrl(updates.slackWebhook.trim());
    if (!check.safe) {
      throw new Error(`Invalid webhook URL: ${check.reason}`);
    }
  }
  currentConfig = {
    ...currentConfig,
    ...updates,
    lastUpdated: new Date().toISOString(),
  };
  logger.info('🔔 Alert settings updated', {
    webhookConfigured: Boolean(currentConfig.slackWebhook),
    notifyOnBlock: currentConfig.notifyOnBlock,
    notifyOnSuspicious: currentConfig.notifyOnSuspicious,
  });
  return currentConfig;
}

function isDiscordWebhook(url: string): boolean {
  return /discord(?:app)?\.com\/api\/webhooks\//i.test(url);
}

export async function sendWebhookAlert(payload: {
  title: string;
  level: 'blocked' | 'suspicious' | 'test';
  agentName?: string;
  threatType?: string;
  reason?: string;
  url?: string;
  confidence?: number;
}): Promise<{ success: boolean; message: string }> {
  const webhookUrl = currentConfig.slackWebhook || process.env.SLACK_WEBHOOK_URL;
  if (!webhookUrl) {
    return { success: false, message: 'No webhook URL configured' };
  }

  const safety = validateOutboundUrl(webhookUrl);
  if (!safety.safe) {
    return { success: false, message: `Webhook URL rejected by SSRF guard: ${safety.reason}` };
  }

  const emoji = payload.level === 'blocked' ? '🚨' : payload.level === 'test' ? '🧪' : '⚠️';
  const colorHex = payload.level === 'blocked' ? '#ef4444' : payload.level === 'test' ? '#3b82f6' : '#f59e0b';
  const colorInt = payload.level === 'blocked' ? 0xef4444 : payload.level === 'test' ? 0x3b82f6 : 0xf59e0b;
  const confidenceText = payload.confidence ? `${Math.round(payload.confidence * 100)}%` : '100%';

  const body = isDiscordWebhook(webhookUrl)
    ? {
        content: `${emoji} **[AgentShield Security]**: ${payload.title}`,
        embeds: [
          {
            color: colorInt,
            fields: [
              { name: 'Severity', value: payload.level.toUpperCase(), inline: true },
              { name: 'Agent', value: payload.agentName || 'System Test', inline: true },
              { name: 'Threat Category', value: payload.threatType || 'N/A', inline: true },
              { name: 'Confidence', value: confidenceText, inline: true },
              { name: 'Reason / Vector', value: payload.reason || payload.title, inline: false },
              { name: 'Target Endpoint', value: payload.url || 'http://localhost:4000/proxy', inline: false },
            ],
            footer: { text: 'AgentShield AI Firewall Runtime Guardrail' },
            timestamp: new Date().toISOString(),
          },
        ],
      }
    : {
        text: `${emoji} *[AgentShield Security]*: ${payload.title}`,
        attachments: [
          {
            color: colorHex,
            fields: [
              { title: 'Severity', value: payload.level.toUpperCase(), short: true },
              { title: 'Agent', value: payload.agentName || 'System Test', short: true },
              { title: 'Threat Category', value: payload.threatType || 'N/A', short: true },
              { title: 'Confidence', value: confidenceText, short: true },
              { title: 'Reason / Vector', value: payload.reason || payload.title, short: false },
              { title: 'Target Endpoint', value: payload.url || 'http://localhost:4000/proxy', short: false },
            ],
            footer: 'AgentShield AI Firewall Runtime Guardrail',
            ts: Math.floor(Date.now() / 1000),
          },
        ],
      };

  try {
    await axios.post(webhookUrl, body, { timeout: 5000 });
    logger.info(`✅ Webhook alert dispatched (${isDiscordWebhook(webhookUrl) ? 'Discord' : 'Slack/Generic'})`);
    return { success: true, message: 'Notification sent successfully to webhook' };
  } catch (err: any) {
    logger.warn(`Failed to dispatch alert webhook: ${err.message}`);
    return { success: false, message: `Webhook error: ${err.message}` };
  }
}
