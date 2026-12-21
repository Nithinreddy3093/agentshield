'use client';

import { X, Shield, AlertTriangle, CheckCircle2, XCircle, EyeOff, Clock, Layers } from 'lucide-react';

export interface TraceStep {
  detector: string;
  ruleId: string;
  verdict: 'pass' | 'flag' | 'block' | 'redact' | 'skip';
  durationMs: number;
  detail: string;
}

export interface InspectableLog {
  agent_name: string;
  method: string;
  target_url: string;
  threat_level: string;
  threat_type?: string | null;
  threat_reason?: string | null;
  confidence_score?: number;
  risk_score?: number;
  rule_id?: string | null;
  shadow_mode?: boolean;
  evasion_flags?: string[];
  redacted_count?: number;
  redacted_types?: string[];
  decision_trace?: TraceStep[];
  payload_preview?: string;
  latency_ms: number;
  response_status?: number;
  created_at?: string;
}

function VerdictBadge({ verdict }: { verdict: TraceStep['verdict'] }) {
  if (verdict === 'pass') {
    return (
      <span className="inline-flex items-center gap-1 text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800">
        <CheckCircle2 className="h-3 w-3" /> Pass
      </span>
    );
  }
  if (verdict === 'block') {
    return (
      <span className="inline-flex items-center gap-1 text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-red-950 text-red-400 border border-red-800">
        <XCircle className="h-3 w-3" /> Block
      </span>
    );
  }
  if (verdict === 'redact') {
    return (
      <span className="inline-flex items-center gap-1 text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-sky-950 text-sky-300 border border-sky-800">
        <EyeOff className="h-3 w-3" /> Redact
      </span>
    );
  }
  if (verdict === 'flag') {
    return (
      <span className="inline-flex items-center gap-1 text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-amber-950 text-amber-400 border border-amber-800">
        <AlertTriangle className="h-3 w-3" /> Flag
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-gray-800 text-gray-400 border border-gray-700">
      Skip
    </span>
  );
}

export function TraceModal({ log, onClose }: { log: InspectableLog | null; onClose: () => void }) {
  if (!log) return null;

  const risk = log.risk_score ?? (log.threat_level === 'blocked' ? 95 : log.threat_level === 'suspicious' ? 55 : 4);
  const riskColor = risk >= 80 ? 'text-red-400' : risk >= 40 ? 'text-amber-400' : 'text-emerald-400';
  const riskBar = risk >= 80 ? 'bg-red-500' : risk >= 40 ? 'bg-amber-500' : 'bg-emerald-500';

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4" onClick={onClose}>
      <div
        className="bg-gray-900 border border-gray-800 rounded-2xl max-w-2xl w-full max-h-[88vh] overflow-y-auto shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-6 py-4 border-b border-gray-800 flex items-center justify-between sticky top-0 bg-gray-900/95 backdrop-blur">
          <div className="flex items-center gap-2.5">
            <Shield className="h-5 w-5 text-blue-500" />
            <div>
              <h2 className="font-bold text-sm text-white">Forensic Decision Trace</h2>
              <p className="text-[11px] font-mono text-gray-400">
                {log.agent_name} · {log.method} {log.target_url}
              </p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-400 hover:text-white p-1 rounded-lg hover:bg-gray-800">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="p-6 space-y-5">
          {/* Risk & Metadata Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="bg-gray-950 border border-gray-800 rounded-xl p-3">
              <span className="text-gray-500 block">Risk Score</span>
              <span className={`text-xl font-bold font-mono ${riskColor}`}>{risk}/100</span>
              <div className="h-1.5 bg-gray-800 rounded-full mt-1.5 overflow-hidden">
                <div className={`h-full ${riskBar}`} style={{ width: `${risk}%` }} />
              </div>
            </div>
            <div className="bg-gray-950 border border-gray-800 rounded-xl p-3">
              <span className="text-gray-500 block">Outcome</span>
              <span className="text-sm font-bold uppercase text-white mt-1 block">
                {log.shadow_mode && log.threat_level === 'suspicious'
                  ? 'SHADOW FLAG'
                  : (log.redacted_count ?? 0) > 0
                  ? 'REDACTED'
                  : log.threat_level}
              </span>
              {log.rule_id && <span className="text-[10px] font-mono text-blue-400">Rule {log.rule_id}</span>}
            </div>
            <div className="bg-gray-950 border border-gray-800 rounded-xl p-3">
              <span className="text-gray-500 block">Confidence</span>
              <span className="text-xl font-bold font-mono text-gray-200">
                {Math.round((log.confidence_score ?? 0) * 100)}%
              </span>
            </div>
            <div className="bg-gray-950 border border-gray-800 rounded-xl p-3">
              <span className="text-gray-500 block">Latency</span>
              <span className="text-xl font-bold font-mono text-gray-200">{log.latency_ms}ms</span>
            </div>
          </div>

          {/* Reason & Evasion Flags */}
          {(log.threat_reason || (log.evasion_flags && log.evasion_flags.length > 0)) && (
            <div className="bg-gray-950 border border-gray-800 rounded-xl p-4 space-y-2 text-xs">
              {log.threat_reason && (
                <div>
                  <span className="text-gray-500 uppercase tracking-wider text-[10px] font-mono block mb-1">
                    Classification Summary
                  </span>
                  <p className="text-gray-200">{log.threat_reason}</p>
                </div>
              )}
              {log.evasion_flags && log.evasion_flags.length > 0 && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {log.evasion_flags.map((flag) => (
                    <span
                      key={flag}
                      className="text-[10px] font-mono bg-purple-950 text-purple-300 border border-purple-800 px-2 py-0.5 rounded"
                    >
                      EVASION: {flag}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Detector Execution Trace */}
          <div>
            <h3 className="text-xs font-semibold text-gray-300 flex items-center gap-1.5 mb-2.5">
              <Layers className="h-3.5 w-3.5 text-blue-400" />
              Per-Detector Execution Pipeline
            </h3>
            <div className="space-y-2">
              {log.decision_trace && log.decision_trace.length > 0 ? (
                log.decision_trace.map((step, idx) => (
                  <div
                    key={`${step.detector}-${idx}`}
                    className="bg-gray-950 border border-gray-800 rounded-lg p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                  >
                    <div className="space-y-0.5 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-gray-200">{step.detector}</span>
                        <span className="text-[10px] font-mono text-gray-500">[{step.ruleId}]</span>
                      </div>
                      <p className="text-gray-400 text-[11px]">{step.detail}</p>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <span className="text-[11px] font-mono text-gray-500 flex items-center gap-1">
                        <Clock className="h-3 w-3" /> {step.durationMs}ms
                      </span>
                      <VerdictBadge verdict={step.verdict} />
                    </div>
                  </div>
                ))
              ) : (
                <p className="text-xs text-gray-500 bg-gray-950 border border-gray-800 rounded-lg p-3">
                  No detailed trace recorded for this legacy entry.
                </p>
              )}
            </div>
          </div>

          {/* Redacted Payload Preview */}
          {log.payload_preview && (
            <div>
              <h3 className="text-xs font-semibold text-gray-300 mb-2">
                Forensic Payload Preview <span className="text-gray-500 font-normal">(auto-sanitized)</span>
              </h3>
              <pre className="bg-gray-950 border border-gray-800 rounded-lg p-3 text-[11px] font-mono text-gray-300 overflow-x-auto whitespace-pre-wrap break-all">
                {log.payload_preview}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
