import Link from 'next/link';
import {
  Shield,
  Zap,
  Lock,
  Eye,
  Bell,
  Code,
  Terminal,
  PlayCircle,
  Check,
  Minus,
  Layers,
  ShieldAlert,
} from 'lucide-react';

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-gray-950 text-white">
      <nav className="border-b border-gray-800 px-6 py-4 flex items-center justify-between max-w-6xl mx-auto">
        <div className="flex items-center gap-2">
          <Shield className="h-6 w-6 text-blue-500" />
          <span className="font-bold text-lg">AgentShield</span>
          <span className="text-[10px] font-mono bg-blue-950 text-blue-400 border border-blue-800 px-1.5 py-0.5 rounded">
            v0.2
          </span>
        </div>
        <div className="flex items-center gap-4">
          <Link href="/dashboard" className="text-gray-400 hover:text-white text-sm transition-colors">
            Console
          </Link>
          <Link
            href="/dashboard/demo"
            className="bg-blue-600 hover:bg-blue-500 text-white text-sm px-4 py-2 rounded-lg transition-colors flex items-center gap-1.5"
          >
            <PlayCircle className="h-4 w-4" />
            Launch Live Demo
          </Link>
        </div>
      </nav>

      {/* Hero */}
      <section className="max-w-5xl mx-auto px-6 pt-20 pb-14 text-center">
        <div className="inline-flex items-center gap-2 bg-blue-950 border border-blue-800 text-blue-300 text-xs px-3 py-1 rounded-full mb-6">
          <Zap className="h-3.5 w-3.5 text-amber-400" />
          <span>Explainable Runtime Firewall for Autonomous AI Agents</span>
        </div>

        <h1 className="text-5xl font-bold mb-6 leading-tight tracking-tight">
          Stop AI Agents From
          <br />
          <span className="text-blue-500">Going Rogue</span>
        </h1>

        <p className="text-lg text-gray-400 mb-10 max-w-2xl mx-auto">
          One reverse-proxy line protects OpenAI, Anthropic, Gemini, and tool-calling agents —
          with Base64 de-obfuscation, inline PII redaction, destructive tool-call guards, shadow mode,
          and full per-detector decision traces.
        </p>

        <div className="flex flex-wrap gap-3 justify-center mb-14">
          <Link
            href="/dashboard/demo"
            className="bg-blue-600 hover:bg-blue-500 text-white px-6 py-3 rounded-lg font-medium transition-colors flex items-center gap-2"
          >
            <PlayCircle className="h-4 w-4" />
            Run 7-Layer Live Demo (No API Key)
          </Link>
          <Link
            href="/dashboard"
            className="border border-gray-700 text-gray-300 hover:text-white hover:border-gray-500 px-6 py-3 rounded-lg font-medium transition-colors"
          >
            Open Security Console
          </Link>
        </div>

        {/* Code snippet — exact route path */}
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 text-left max-w-2xl mx-auto shadow-2xl">
          <div className="flex items-center gap-2 mb-4">
            <div className="h-3 w-3 rounded-full bg-red-500" />
            <div className="h-3 w-3 rounded-full bg-yellow-500" />
            <div className="h-3 w-3 rounded-full bg-green-500" />
            <span className="text-gray-500 text-xs font-mono ml-2">1-line reverse proxy integration</span>
          </div>
          <pre className="text-xs sm:text-sm font-mono overflow-x-auto leading-relaxed">
            <code>
              <span className="text-gray-500">{'// Before (unprotected agent)'}</span>{'\n'}
              <span className="text-red-400">- </span>
              <span className="text-gray-300">{'baseURL: "https://api.openai.com/v1"'}</span>{'\n\n'}
              <span className="text-gray-500">{'// After (protected by AgentShield)'}</span>{'\n'}
              <span className="text-emerald-400">+ </span>
              <span className="text-gray-200">{'baseURL: "http://localhost:4000/proxy/openai"'}</span>{'\n'}
              <span className="text-emerald-400">+ </span>
              <span className="text-blue-300">{'defaultHeaders: { "x-agentshield-key": key, "x-agent-name": "support-bot" }'}</span>
            </code>
          </pre>
        </div>
      </section>

      {/* Why AgentShield is Unique */}
      <section className="max-w-5xl mx-auto px-6 py-12">
        <h2 className="text-2xl font-bold text-center mb-3">Why AgentShield Is Different</h2>
        <p className="text-center text-gray-400 text-sm mb-8 max-w-xl mx-auto">
          Built specifically for autonomous tool-calling pipelines — not just static chat moderation.
        </p>

        <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
          <table className="w-full text-xs sm:text-sm">
            <thead>
              <tr className="border-b border-gray-800 text-gray-400">
                <th className="text-left px-5 py-3">Capability</th>
                <th className="text-center px-4 py-3">Traditional WAF</th>
                <th className="text-center px-4 py-3">Basic LLM Filter</th>
                <th className="text-center px-4 py-3 text-blue-400">AgentShield</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800/60">
              {[
                ['Base64 & zero-width de-obfuscation', false, false, true],
                ['Inline PII / API key redaction (keep running)', false, false, true],
                ['Tool-call guard (DROP TABLE, rm -rf, IMDS)', false, false, true],
                ['Per-detector Decision Trace & Risk Score', false, false, true],
                ['Shadow / Monitoring rollout mode', false, false, true],
                ['Runaway recursive loop throttling + Kill-Switch', false, false, true],
                ['Zero-key mock upstream for instant demos', false, false, true],
              ].map(([label, waf, filter, shield]) => (
                <tr key={String(label)} className="hover:bg-gray-800/30">
                  <td className="px-5 py-3 text-gray-200">{label}</td>
                  <td className="px-4 py-3 text-center">
                    {waf ? <Check className="h-4 w-4 text-emerald-400 mx-auto" /> : <Minus className="h-4 w-4 text-gray-600 mx-auto" />}
                  </td>
                  <td className="px-4 py-3 text-center">
                    {filter ? <Check className="h-4 w-4 text-emerald-400 mx-auto" /> : <Minus className="h-4 w-4 text-gray-600 mx-auto" />}
                  </td>
                  <td className="px-4 py-3 text-center">
                    {shield && <Check className="h-4 w-4 text-emerald-400 mx-auto" />}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Feature Grid */}
      <section className="max-w-5xl mx-auto px-6 py-12">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
          {[
            {
              icon: <Layers className="h-5 w-5 text-blue-400" />,
              title: 'Decision Trace Explainability',
              desc: 'Every allow, redact, flag, or block emits timed per-detector verdicts, matched rules, evasion flags, and a 0–100 risk score.',
            },
            {
              icon: <Lock className="h-5 w-5 text-amber-400" />,
              title: 'Luhn PII & Inline Redaction',
              desc: 'Catches SSNs, Luhn-verified cards, OpenAI/Anthropic/GitHub/AWS/Slack keys — either blocking or scrubbing inline.',
            },
            {
              icon: <Terminal className="h-5 w-5 text-purple-400" />,
              title: 'Tool-Call Intent Firewall',
              desc: 'Stops destructive agent actions (DROP TABLE, rm -rf, curl | sh, cloud IMDS SSRF) inside tool_calls before execution.',
            },
            {
              icon: <ShieldAlert className="h-5 w-5 text-red-400" />,
              title: 'De-Obfuscation Engine',
              desc: 'Strips zero-width characters, unescapes JSON newlines, decodes Base64 injections, and scans full payloads (no 4 KB truncation).',
            },
            {
              icon: <Eye className="h-5 w-5 text-emerald-400" />,
              title: 'Shadow Mode & Trust Score',
              desc: 'Roll out rules safely in monitoring mode while tracking live per-agent trust scores and one-click kill-switch quarantine.',
            },
            {
              icon: <Bell className="h-5 w-5 text-sky-400" />,
              title: 'Slack, Discord & SSRF Guards',
              desc: 'Native Slack & Discord webhook alerts with SSRF protection across both webhooks and /proxy/custom targets.',
            },
          ].map((f) => (
            <div key={f.title} className="bg-gray-900 border border-gray-800 rounded-xl p-5">
              <div className="mb-3">{f.icon}</div>
              <h3 className="font-semibold text-sm mb-1.5">{f.title}</h3>
              <p className="text-gray-400 text-xs leading-relaxed">{f.desc}</p>
            </div>
          ))}
        </div>
      </section>

      <footer className="border-t border-gray-800 px-6 py-8 text-center text-gray-500 text-xs">
        <div className="flex items-center justify-center gap-2 mb-1.5">
          <Shield className="h-4 w-4 text-blue-500" />
          <span className="font-semibold text-white">AgentShield</span>
        </div>
        <p>Apache-2.0 Open-Source AI Agent Firewall &amp; Runtime Guardrail</p>
      </footer>
    </div>
  );
}
