'use client';

import { useEffect, useState, useCallback } from 'react';
import { Settings, Sliders, Wifi, WifiOff, CheckCircle2, Shield, RefreshCw } from 'lucide-react';
import { ADMIN_API_BASE, getAdminHeaders } from '@/lib/config';

type RuleAction = 'block' | 'redact' | 'alert' | 'log';

interface GuardrailRule {
  id: string;
  name: string;
  category: 'injection' | 'pii' | 'loop' | 'network' | 'tool';
  description: string;
  action: RuleAction;
  enabled: boolean;
  strictness: 'high' | 'medium' | 'low';
  supportedActions?: RuleAction[];
}

export default function RulesPage() {
  const [rules, setRules] = useState<GuardrailRule[]>([]);
  const [confidenceThreshold, setConfidenceThreshold] = useState(85);
  const [proxyOnline, setProxyOnline] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saveToast, setSaveToast] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setSaveToast(msg);
    setTimeout(() => setSaveToast(null), 2500);
  };

  const fetchRules = useCallback(async () => {
    try {
      const res = await fetch(`${ADMIN_API_BASE}/rules`, { headers: getAdminHeaders() });
      if (res.ok) {
        const data = await res.json();
        setRules(data.rules || []);
        if (data.confidenceThreshold) {
          setConfidenceThreshold(data.confidenceThreshold);
        }
        setProxyOnline(true);
      } else {
        setProxyOnline(false);
      }
    } catch {
      setProxyOnline(false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchRules();
  }, [fetchRules]);

  const toggleRule = async (id: string, currentEnabled: boolean) => {
    const nextState = !currentEnabled;
    // Optimistic UI update
    setRules((prev) =>
      prev.map((r) => (r.id === id ? { ...r, enabled: nextState } : r))
    );

    try {
      const res = await fetch(`${ADMIN_API_BASE}/rules/${id}`, {
        method: 'POST',
        headers: getAdminHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ enabled: nextState }),
      });
      if (res.ok) {
        showToast(`Rule ${nextState ? 'enabled' : 'disabled'} on proxy`);
      }
    } catch {
      showToast('Proxy unreachable — rule change pending restart');
    }
  };

  const updateAction = async (id: string, action: GuardrailRule['action']) => {
    setRules((prev) =>
      prev.map((r) => (r.id === id ? { ...r, action } : r))
    );

    try {
      const res = await fetch(`${ADMIN_API_BASE}/rules/${id}`, {
        method: 'POST',
        headers: getAdminHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ action }),
      });
      if (res.ok) {
        showToast(`Policy updated to: ${action.toUpperCase()}`);
      }
    } catch {
      showToast('Proxy unreachable');
    }
  };

  const updateThreshold = async (value: number) => {
    setConfidenceThreshold(value);
    try {
      await fetch(`${ADMIN_API_BASE}/rules-threshold`, {
        method: 'POST',
        headers: getAdminHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ threshold: value }),
      });
    } catch {
      // ignore
    }
  };

  return (
    <div className="p-6 space-y-6">
      {/* Toast */}
      {saveToast && (
        <div className="fixed bottom-6 right-6 z-50 bg-gray-900 border border-blue-500/50 text-white px-4 py-2.5 rounded-xl shadow-xl flex items-center gap-2 text-xs font-mono">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          <span>{saveToast}</span>
        </div>
      )}

      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <Settings className="h-6 w-6 text-blue-500" />
            Firewall Guardrails & Runtime Policies
          </h1>
          <p className="text-gray-400 text-sm mt-1">
            Real-time policy enforcement engine — changes take effect immediately across all active agents
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button onClick={fetchRules} className="text-gray-400 hover:text-white transition-colors" title="Refresh">
            <RefreshCw className="h-4 w-4" />
          </button>
          <span className={`flex items-center gap-1.5 text-xs ${proxyOnline ? 'text-emerald-400' : 'text-red-400'}`}>
            {proxyOnline ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
            {proxyOnline ? 'Enforcement Engine Synchronized' : 'Proxy Offline'}
          </span>
        </div>
      </div>

      {/* Global Sensitivity Card */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Sliders className="h-4 w-4 text-blue-400" />
            Global AI Threat Confidence Threshold
          </div>
          <p className="text-xs text-gray-400">
            Automatically enforce block actions when the security classifier confidence meets or exceeds this score.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <input
            type="range"
            min="50"
            max="95"
            value={confidenceThreshold}
            onChange={(e) => updateThreshold(Number(e.target.value))}
            className="w-40 accent-blue-500"
          />
          <span className="font-mono text-sm font-bold bg-blue-950 text-blue-400 border border-blue-800 px-2.5 py-1 rounded">
            {confidenceThreshold}%
          </span>
        </div>
      </div>

      {/* Rules List */}
      <div className="space-y-3">
        {loading && (
          <div className="text-center py-12 text-gray-500">
            <Shield className="h-8 w-8 mx-auto mb-2 animate-pulse text-gray-700" />
            Loading guardrails from proxy...
          </div>
        )}

        {rules.map((rule) => (
          <div
            key={rule.id}
            className={`border rounded-xl p-5 bg-gray-900 transition-all ${
              rule.enabled ? 'border-gray-800' : 'border-gray-800/40 opacity-60'
            }`}
          >
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="space-y-1.5 flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-sm text-white">{rule.name}</span>
                  <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded bg-gray-800 text-gray-300">
                    {rule.category}
                  </span>
                  <span className="text-[10px] px-2 py-0.5 rounded bg-blue-950 text-blue-400 border border-blue-800">
                    {rule.strictness} strictness
                  </span>
                </div>
                <p className="text-xs text-gray-400">{rule.description}</p>
              </div>

              {/* Actions & Toggle */}
              <div className="flex items-center gap-3">
                <select
                  value={rule.action}
                  disabled={!rule.enabled}
                  onChange={(e) => updateAction(rule.id, e.target.value as GuardrailRule['action'])}
                  className="bg-gray-950 border border-gray-800 text-xs rounded-lg px-2.5 py-1.5 text-gray-300 focus:outline-none focus:border-blue-500 disabled:opacity-50"
                >
                  <option value="block">Action: Instant Block</option>
                  {(rule.supportedActions?.includes('redact') || rule.category === 'pii') && (
                    <option value="redact">Action: Inline Redact</option>
                  )}
                  <option value="alert">Action: Alert Only</option>
                  <option value="log">Action: Silent Log</option>
                </select>

                <button
                  onClick={() => toggleRule(rule.id, rule.enabled)}
                  className={`w-12 h-6 rounded-full transition-colors relative flex items-center px-1 ${
                    rule.enabled ? 'bg-blue-600' : 'bg-gray-800'
                  }`}
                  title={rule.enabled ? 'Disable guardrail' : 'Enable guardrail'}
                >
                  <span
                    className={`h-4 w-4 rounded-full bg-white transition-transform ${
                      rule.enabled ? 'translate-x-6' : 'translate-x-0'
                    }`}
                  />
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
