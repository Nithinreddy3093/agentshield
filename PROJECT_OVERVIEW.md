# 🛡️ AgentShield — Project Overview & Executive Summary

> **AI Agent Firewall & Runtime Guardrail**  
> *Real-time threat interception, policy enforcement, and forensic telemetry for autonomous AI agents.*

---

## 1. Executive Summary

**AgentShield** is an open, developer-first runtime firewall designed specifically for autonomous AI agents. 

As software engineering rapidly moves from static LLM chatbots to **autonomous agents** that interact directly with databases, execute code, call external APIs, and trigger webhooks, a dangerous security gap has emerged: **agents can be hijacked, tricked, or enter runaway loops with zero guardrails.**

AgentShield sits as a reverse-proxy security layer between your AI agents and external services (LLM providers, enterprise databases, and third-party APIs). Every outbound or inbound action is intercepted, analyzed for security threats in real-time (sub-5ms latency), logged into an immutable forensic audit trail, and blocked if it violates security policies.

---

## 2. The Problem: The "Agentic Web" Security Crisis

### Traditional Security Tools Fail on AI Agents
* **Standard WAFs (Cloudflare, AWS WAF):** Only look for traditional web exploits (SQL injection, XSS, DDoS). They have zero understanding of prompt semantics, natural language jailbreaks, or tool-calling intent.
* **Basic LLM Guardrails:** Most existing tools only protect human-facing chat boxes (filtering toxic text), ignoring agent execution pipelines, automated tool calls, and backend data exfiltration.

### The 4 Major Threats AgentShield Solves
1. **Prompt Injection & Jailbreaks**: Third-party untrusted data tricks the agent into ignoring instructions and dumping system keys.
2. **Data Exfiltration & PII Leakage**: Agent writes customer PII, credit cards, or credentials to unauthorized external APIs.
3. **Runaway Loops & DoS**: Infinite recursive tool-calling that burns thousands of dollars in LLM tokens in minutes.
4. **Unauthorized Actions & Scope Creep**: Agent exceeds its intended scope (e.g., attempting administrative actions or calling unauthorized endpoints).

---

## 3. How AgentShield Works

AgentShield uses a transparent proxy architecture requiring only a **single line of code** to integrate:

```typescript
// Standard unprotected call
const openai = new OpenAI({ baseURL: "https://api.openai.com/v1" });

// Protected by AgentShield
const openai = new OpenAI({ 
  baseURL: "http://localhost:4000/proxy/openai",
  defaultHeaders: { 
    "x-agentshield-key": "as_live_your_key",
    "x-agent-name": "support-agent"
  }
});
```

---

## 4. Key Platform Features

* **Real-time Threat Interception**: Sub-millisecond regex & pattern filters for instant blocking, plus optional semantic AI classification.
* **Interactive Threat Testbench**: Built-in simulator to test and demo prompt injection, PII leak, and safe calls live.
* **Live Audit Console**: Full timeline of all agent activities, target endpoints, confidence scores, and reasons.
* **Agent Fleet Directory & Kill-Switch**: Roster of all active agents with one-click emergency quarantine.
* **Custom Guardrails & Sensitivity Thresholds**: Fine-tune detection rules and confidence criteria.
* **Multi-channel Alerting**: Instant webhook dispatches to Slack, Discord, and Email on critical incidents.

---

## 5. Technology Architecture

* **Proxy Core**: Node.js, Express, TypeScript, Axios (Port 4000)
* **Dashboard Console**: Next.js 14, Tailwind CSS, Lucide icons (Port 3000)
* **Storage & Events**: PostgreSQL (Supabase) + local in-memory fallback for immediate zero-config demoing
* **Semantic Classifier**: Claude Haiku / Heuristic Pattern Engines
