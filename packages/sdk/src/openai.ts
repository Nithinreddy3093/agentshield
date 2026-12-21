import { AgentShield } from './client';
import { AgentShieldConfig } from './types';

/**
 * Creates OpenAI client configuration parameters routed through the AgentShield firewall.
 * 
 * Example usage:
 * ```ts
 * import OpenAI from 'openai';
 * import { withAgentShield } from 'agentshield-sdk';
 * 
 * const openai = new OpenAI(withAgentShield({
 *   apiKey: 'as_live_your_key',
 *   agentName: 'customer-support-bot',
 * }));
 * ```
 */
export function withAgentShield(config: Omit<AgentShieldConfig, 'provider'> & { openaiApiKey?: string }) {
  const shield = new AgentShield({
    ...config,
    provider: 'openai',
  });

  const sdkOptions = shield.getSDKOptions();

  return {
    baseURL: sdkOptions.baseURL,
    apiKey: config.openaiApiKey || process.env.OPENAI_API_KEY || 'sk-proxy-mode',
    defaultHeaders: sdkOptions.defaultHeaders,
  };
}
