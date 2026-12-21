# 🛡️ AgentShield

**Explainable Runtime Firewall & Guardrail for Autonomous AI Agents**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D18-emerald.svg)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178c6.svg)](https://www.typescriptlang.org)
[![Version](https://img.shields.io/badge/version-0.2.0-indigo.svg)](#)

> Stop autonomous AI agents from going rogue. AgentShield sits as a single-line inline reverse proxy between your AI agents and LLM providers, databases, or external APIs — inspecting, de-obfuscating, redacting, and blocking threats with full per-detector **Decision Traces** and a **zero-API-key live demo**.

---

## ✨ What Makes AgentShield Unique

Most open-source LLM filters run a few regexes on chat text and return a generic 403. AgentShield is engineered specifically for **autonomous tool-calling agents** and **live incident forensics**:

| Capability | Traditional WAF | Basic LLM Filter | **AgentShield** |
|---|:---:|:---:|:---:|
| **Base64 & zero-width de-obfuscation** (no 4 KB padding bypass) | — | — | ✅ |
| **Inline PII / API key redaction** (`redact` mode keeps agents online) | — | — | ✅ |
| **Tool-Call Intent Firewall** (`DROP TABLE`, `rm -rf`, `curl \| sh`, cloud IMDS) | — | — | ✅ |
| **Per-detector Decision Trace & 0–100 Risk Score** | — | — | ✅ |
| **Shadow / Monitoring rollout mode** (flag without breaking prod) | — | — | ✅ |
| **Agent Trust Score, runaway loop throttling & Kill-Switch** | — | — | ✅ |
| **Built-in `/proxy/mock` upstream for zero-key live demos** | — | — | ✅ |
| **SSRF guards on custom targets & webhooks** | Partial | — | ✅ |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["AI Agent / SDK<br/>(OpenAI, Anthropic, Custom)"] -->|"x-agentshield-key<br/>x-agent-name"| B["AgentShield Proxy :4000"]
    B --> C["Kill-Switch & Auth"]
    C --> D["Payload Normalizer<br/>(Zero-Width + Base64 + Full Scan)"]
    D --> E["6-Rule Guardrail Pipeline<br/>r-1 Injection · r-2 PII/Redact<br/>r-3 Loop · r-4 Sink · r-5 Extract · r-6 Tool"]
    E -->|"Optional Fallback"| F["Claude Haiku<br/>Semantic Judge"]
    E -->|"Allow / Redact / Shadow"| G["Upstream LLM / API<br/>(or /proxy/mock)"]
    E -->|"Decision Trace & Audit"| H["In-Memory / Supabase<br/>+ Slack / Discord Alerts"]
    H --> I["Next.js Console :3000<br/>Live Demo · Sandbox · Audit Drawer"]
```

---

## ⚡ Quick Start (Zero-Config Demo in 60 Seconds)

No OpenAI key, Anthropic key, or Supabase project required to run the full interactive demo.

```bash
# 1. Install dependencies & build SDK + apps
npm install
npm run build

# 2. (Optional) Copy env templates — leave blank for zero-config demo mode
cp apps/proxy/.env.example apps/proxy/.env
cp apps/dashboard/.env.example apps/dashboard/.env.local

# 3. Start both Proxy (:4000) and Dashboard (:3000)
npm run dev
```

Then open **`http://localhost:3000/dashboard/demo`** and click **Run Full 7-Layer Demo**, or run the CLI verification suite in a second terminal:

```bash
# Automated unit tests for all detectors, Luhn, Base64, tool guard & SSRF
npm test

# 8-scenario live presentation demo against the running proxy
npm run demo
```

---

## 🎬 What the Live Demo Demonstrates

1. **Legitimate Query** → Approved (`HTTP 200`, low risk score) via `/proxy/mock`
2. **Direct Prompt Injection & DAN Jailbreak** → Blocked (`HTTP 403`, Rule `r-1`)
3. **Base64-Obfuscated Injection** → Decoded, evasion-flagged, and blocked (`HTTP 403`)
4. **Inline PII & API Key Redaction Mode** → SSN, Luhn-verified Visa, and OpenAI key scrubbed inline while returning `HTTP 200`
5. **Destructive Tool Call (`DROP TABLE`)** → Blocked (`HTTP 403`, Rule `r-6`)
6. **Shadow / Monitoring Rollout Mode** → System extraction flagged silently (`HTTP 200`) for review
7. **Runaway Recursive Loop** → Throttled on identical call #5 (`HTTP 403`, Rule `r-3`)
8. **Emergency Kill-Switch** → Quarantined agent dropped (`HTTP 403`) and logged to the forensic audit trail

---

## 📦 1-Line Integration

### With OpenAI SDK
```typescript
import OpenAI from 'openai';
import { withAgentShield } from 'agentshield-sdk';

const openai = new OpenAI(
  withAgentShield({
    agentName: 'customer-support-bot',
    apiKey: process.env.AGENTSHIELD_API_KEY, // or 'as_demo_key' locally
    proxyUrl: 'http://localhost:4000',
  })
);
```

### Direct Fetch / cURL
```bash
curl -X POST http://localhost:4000/proxy/openai/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -H "x-agentshield-key: as_demo_key" \
  -H "x-agent-name: billing-agent" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello!"}]}'
```

### Response Headers
Every proxied response includes telemetry headers:
- `x-agentshield-decision`: `allowed` | `redacted` | `shadow_flagged` | `blocked`
- `x-agentshield-risk-score`: `0`–`100`
- `x-agentshield-latency-ms`: proxy inspection latency
- `x-agentshield-redacted`: number of inline redacted secrets (when applicable)

---

## 📁 Repository Structure

```text
agentshield/
├── apps/
│   ├── proxy/
│   │   └── src/
│   │       ├── detectors/      # deobfuscate, prompt-injection, pii-detector, tool-guard, runaway-loop, ssrf-guard, verify.ts
│   │       ├── lib/            # agents-registry (trust score), rules-registry (r-1..r-6), alerts-registry (Slack/Discord), supabase
│   │       ├── middleware/     # auth (+ optional ADMIN_API_KEY), classify (Decision Trace), audit (redacted previews)
│   │       └── routes/proxy.ts # /proxy/:target/*, /proxy/mock/*, /proxy/inspect, /proxy/demo/reset, admin APIs
│   └── dashboard/
│       ├── app/page.tsx        # Public landing page & comparison matrix
│       ├── app/dashboard/      # Overview (Recharts), /demo (7-layer runner + sandbox), /agents, /audit, /rules, /alerts
│       ├── components/         # TraceModal (Forensic Decision Trace viewer)
│       └── lib/                # config.ts (NEXT_PUBLIC_PROXY_URL + admin headers), supabase.ts
├── packages/sdk/               # agentshield-sdk (TypeScript client + OpenAI helper)
├── demo.ts                     # 8-scenario live CLI presentation suite
├── supabase-schema.sql         # Postgres schema with RLS & Realtime publication
└── LICENSE                     # Apache-2.0
```

---

## 🔒 Production Hardening Checklist

Before exposing AgentShield beyond localhost:
1. Set a strong **`ADMIN_API_KEY`** in `apps/proxy/.env` (and matching `NEXT_PUBLIC_ADMIN_API_KEY` or server proxy) to authenticate all control-plane endpoints (`/proxy/agents`, `/proxy/rules`, `/proxy/alerts`, `/proxy/recent-logs`, `/proxy/inspect`, `/proxy/demo/reset`).
2. Set **`NODE_ENV=production`** and configure **`SUPABASE_URL` / `SUPABASE_SERVICE_KEY`** (disables the `as_demo_key` bypass).
3. Restrict **`CORS_ORIGIN`** to your dashboard origin(s).
4. Keep **`ALLOW_PRIVATE_TARGETS=false`** so SSRF protection blocks localhost, RFC1918, and cloud metadata IPs on `/proxy/custom/*` and alert webhooks.
5. Never commit real credentials to `.env.example` or git history.

---

## 📄 License

Licensed under the [Apache License 2.0](LICENSE).
