import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { proxyRouter } from './routes/proxy';
import { logger } from './middleware/logger';

const app = express();
const PORT = process.env.PORT || 4000;

// ── Middleware ──────────────────────────────────────────────
const corsOriginEnv = process.env.CORS_ORIGIN;
const corsOptions: cors.CorsOptions = corsOriginEnv
  ? {
      origin: corsOriginEnv.split(',').map((s) => s.trim()),
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
    }
  : {};
app.use(cors(corsOptions));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// ── Health check ────────────────────────────────────────────
app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'agentshield-proxy',
    version: '0.2.0',
    features: [
      'prompt_injection_defense',
      'base64_zero_width_deobfuscation',
      'luhn_pii_detection_and_redaction',
      'tool_call_guardrail',
      'runaway_loop_throttler',
      'shadow_monitoring_mode',
      'decision_trace_explainability',
      'mock_llm_demo_upstream',
      'ssrf_guard',
    ],
    adminAuthEnabled: Boolean(process.env.ADMIN_API_KEY),
  });
});

// ── Main proxy routes ───────────────────────────────────────
//   http://localhost:4000/proxy/openai    → proxies to api.openai.com/v1
//   http://localhost:4000/proxy/anthropic → proxies to api.anthropic.com
//   http://localhost:4000/proxy/gemini    → proxies to generativelanguage.googleapis.com
//   http://localhost:4000/proxy/mock      → built-in zero-key demo LLM upstream
//   http://localhost:4000/proxy/custom    → proxies to x-target-url (SSRF-guarded)
app.use('/proxy', proxyRouter);

// ── Start server ────────────────────────────────────────────
app.listen(PORT, () => {
  logger.info(`🛡️  AgentShield Proxy v0.2.0 running on http://localhost:${PORT}`);
  logger.info(`📊  Dashboard: http://localhost:3000`);
  logger.info(`🧪  Live Demo Upstream: http://localhost:${PORT}/proxy/mock/chat/completions`);
  logger.info(`✅  Health: http://localhost:${PORT}/health`);
});

export default app;
