import axios, { AxiosInstance, AxiosError } from 'axios';
import { AgentShieldConfig, SecurityCheckResult, ShieldedRequestOptions } from './types';

export class AgentShieldSecurityError extends Error {
  public threatType?: string;
  public reason?: string;
  public ruleId?: string;
  public confidence?: number;
  public riskScore?: number;
  public evasionFlags?: string[];
  public decisionTrace?: SecurityCheckResult['decisionTrace'];
  public requestId?: string;

  constructor(message: string, result: SecurityCheckResult) {
    super(message);
    this.name = 'AgentShieldSecurityError';
    this.threatType = result.threatType;
    this.reason = result.reason;
    this.ruleId = result.ruleId;
    this.confidence = result.confidence;
    this.riskScore = result.riskScore;
    this.evasionFlags = result.evasionFlags;
    this.decisionTrace = result.decisionTrace;
    this.requestId = result.requestId;
  }
}

export class AgentShield {
  private config: Required<Omit<AgentShieldConfig, 'customTargetUrl'>> & { customTargetUrl?: string };
  private http: AxiosInstance;

  constructor(config: AgentShieldConfig) {
    const proxyUrl = config.proxyUrl || process.env.AGENTSHIELD_PROXY_URL || 'http://localhost:4000';
    const apiKey = config.apiKey || process.env.AGENTSHIELD_API_KEY || 'as_demo_key';

    this.config = {
      apiKey,
      agentName: config.agentName,
      proxyUrl: proxyUrl.replace(/\/$/, ''),
      provider: config.provider || 'openai',
      customTargetUrl: config.customTargetUrl,
      throwOnBlock: config.throwOnBlock ?? true,
    };

    this.http = axios.create({
      baseURL: `${this.config.proxyUrl}/proxy/${this.config.provider}`,
      headers: {
        'x-agentshield-key': this.config.apiKey,
        'x-agent-name': this.config.agentName,
        'Content-Type': 'application/json',
        ...(this.config.customTargetUrl ? { 'x-target-url': this.config.customTargetUrl } : {}),
      },
      timeout: 30000,
    });
  }

  /**
   * Returns standard baseURL and headers to configure any 3rd party AI SDK (OpenAI, Anthropic, etc.)
   */
  public getSDKOptions() {
    return {
      baseURL: `${this.config.proxyUrl}/proxy/${this.config.provider}`,
      defaultHeaders: {
        'x-agentshield-key': this.config.apiKey,
        'x-agent-name': this.config.agentName,
        ...(this.config.customTargetUrl ? { 'x-target-url': this.config.customTargetUrl } : {}),
      },
    };
  }

  /**
   * Execute a raw HTTP request through the AgentShield firewall
   */
  public async request<T = unknown>(options: ShieldedRequestOptions): Promise<T> {
    const cleanPath = options.path.startsWith('/') ? options.path.slice(1) : options.path;

    try {
      const response = await this.http.request<T>({
        method: options.method || 'POST',
        url: cleanPath,
        data: options.data,
        params: options.params,
        headers: options.headers,
      });
      return response.data;
    } catch (err: unknown) {
      if (axios.isAxiosError(err)) {
        const axiosErr = err as AxiosError<{
          error?: string;
          threatType?: string;
          reason?: string;
          ruleId?: string;
          confidence?: number;
          riskScore?: number;
          evasionFlags?: string[];
          decisionTrace?: SecurityCheckResult['decisionTrace'];
          requestId?: string;
        }>;

        if (axiosErr.response?.status === 403 && axiosErr.response.data?.threatType) {
          const threatData = axiosErr.response.data;
          const result: SecurityCheckResult = {
            blocked: true,
            threatType: threatData.threatType,
            reason: threatData.reason,
            ruleId: threatData.ruleId,
            confidence: threatData.confidence,
            riskScore: threatData.riskScore,
            evasionFlags: threatData.evasionFlags,
            decisionTrace: threatData.decisionTrace,
            requestId: threatData.requestId,
          };

          if (this.config.throwOnBlock) {
            throw new AgentShieldSecurityError(
              `[AgentShield Blocked] ${threatData.threatType}: ${threatData.reason}`,
              result
            );
          }
        }
      }
      throw err;
    }
  }

  /**
   * Quick utility to inspect if the proxy is healthy and responding
   */
  public async checkHealth(): Promise<boolean> {
    try {
      const res = await axios.get(`${this.config.proxyUrl}/health`);
      return res.status === 200 && res.data?.status === 'ok';
    } catch {
      return false;
    }
  }
}
