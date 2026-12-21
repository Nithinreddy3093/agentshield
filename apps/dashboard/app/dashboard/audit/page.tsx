'use client';

import { useEffect, useState, useCallback } from 'react';
import { ScrollText, Search, Shield, RefreshCw, Download, EyeOff } from 'lucide-react';
import { formatDistanceToNow } from 'date-fns';
import { ADMIN_API_BASE, getAdminHeaders } from '@/lib/config';
import { TraceModal, InspectableLog } from '@/components/TraceModal';

interface AuditLogRow extends InspectableLog {
  id: string;
  action_type: string;
}

export default function AuditLogPage() {
  const [logs, setLogs] = useState<AuditLogRow[]>([]);
  const [filterLevel, setFilterLevel] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [proxyOnline, setProxyOnline] = useState(false);
  const [selectedLog, setSelectedLog] = useState<AuditLogRow | null>(null);

  const fetchLogs = useCallback(async () => {
    try {
      const res = await fetch(`${ADMIN_API_BASE}/recent-logs`, { headers: getAdminHeaders() });
      if (res.ok) {
        const data = await res.json();
        const mapped: AuditLogRow[] = (data.logs || []).map((l: any, i: number) => ({
          id: l.id || `mem-${i}-${l.createdAt}`,
          agent_name: l.agentName || 'unknown',
          action_type: l.actionType || 'api_call',
          target_url: l.targetUrl || '',
          method: l.method || 'POST',
          threat_level: l.blocked ? 'blocked' : l.classification?.threatLevel || 'safe',
          threat_type: l.classification?.threatType,
          threat_reason: l.classification?.threatReason,
          confidence_score: l.classification?.confidenceScore ?? 0,
          risk_score: l.classification?.riskScore ?? 0,
          rule_id: l.classification?.ruleId,
          shadow_mode: l.classification?.shadowMode,
          evasion_flags: l.classification?.evasionFlags,
          redacted_count: l.classification?.redactedCount ?? 0,
          redacted_types: l.classification?.redactedTypes ?? [],
          decision_trace: l.classification?.decisionTrace ?? [],
          payload_preview: l.requestPayloadPreview,
          latency_ms: l.latencyMs || 0,
          response_status: l.responseStatus,
          created_at: l.createdAt || new Date().toISOString(),
        }));
        setLogs(mapped);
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
    fetchLogs();
    const interval = setInterval(fetchLogs, 4000);
    return () => clearInterval(interval);
  }, [fetchLogs]);

  const filteredLogs = logs.filter((log) => {
    if (filterLevel === 'redacted') {
      if (!(log.redacted_count && log.redacted_count > 0)) return false;
    } else if (filterLevel !== 'all' && log.threat_level !== filterLevel) {
      return false;
    }
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      return (
        log.agent_name.toLowerCase().includes(q) ||
        log.target_url.toLowerCase().includes(q) ||
        (log.threat_reason && log.threat_reason.toLowerCase().includes(q)) ||
        (log.threat_type && log.threat_type.toLowerCase().includes(q)) ||
        (log.rule_id && log.rule_id.toLowerCase().includes(q))
      );
    }
    return true;
  });

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(filteredLogs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `agentshield-audit-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const counts: Record<string, number> = {
    all: logs.length,
    blocked: logs.filter((l) => l.threat_level === 'blocked').length,
    redacted: logs.filter((l) => (l.redacted_count ?? 0) > 0).length,
    suspicious: logs.filter((l) => l.threat_level === 'suspicious' && !(l.redacted_count ?? 0)).length,
    safe: logs.filter((l) => l.threat_level === 'safe').length,
  };

  return (
    <div className="p-6 space-y-6">
      <TraceModal log={selectedLog} onClose={() => setSelectedLog(null)} />

      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <ScrollText className="h-6 w-6 text-blue-500" />
            Runtime Audit Trail &amp; Forensic Log
          </h1>
          <p className="text-gray-400 text-sm mt-1">
            Click any event to inspect its timed Decision Trace, evasion flags, and sanitized payload preview
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={exportJson}
            disabled={filteredLogs.length === 0}
            className="border border-gray-700 hover:border-gray-500 text-gray-300 px-3 py-1.5 rounded-lg text-xs flex items-center gap-1.5 disabled:opacity-40"
          >
            <Download className="h-3.5 w-3.5" />
            Export JSON
          </button>
          <button onClick={fetchLogs} className="text-gray-400 hover:text-white transition-colors" title="Refresh">
            <RefreshCw className="h-4 w-4" />
          </button>
          <span className={`text-xs ${proxyOnline ? 'text-emerald-400' : 'text-red-400'}`}>
            {proxyOnline ? `${logs.length} events` : 'Proxy offline'}
          </span>
        </div>
      </div>

      {/* Filter & Search */}
      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="h-4 w-4 absolute left-3 top-2.5 text-gray-500" />
          <input
            type="text"
            placeholder="Search by agent, URL, rule ID, or threat reason..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-gray-900 border border-gray-800 rounded-lg pl-9 pr-4 py-2 text-xs text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
          />
        </div>

        <div className="flex flex-wrap gap-2">
          {(['all', 'blocked', 'redacted', 'suspicious', 'safe'] as const).map((lvl) => (
            <button
              key={lvl}
              onClick={() => setFilterLevel(lvl)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium uppercase tracking-wider transition-colors ${
                filterLevel === lvl
                  ? 'bg-blue-600 text-white'
                  : 'bg-gray-900 text-gray-400 hover:text-white border border-gray-800'
              }`}
            >
              {lvl} {counts[lvl] > 0 && <span className="ml-1 opacity-70">({counts[lvl]})</span>}
            </button>
          ))}
        </div>
      </div>

      {/* Logs Table */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-gray-800 text-gray-500 font-mono">
                <th className="text-left px-4 py-3">Timestamp</th>
                <th className="text-left px-4 py-3">Agent</th>
                <th className="text-left px-4 py-3">Method &amp; Destination</th>
                <th className="text-left px-4 py-3">Outcome</th>
                <th className="text-left px-4 py-3">Threat Reason</th>
                <th className="text-right px-4 py-3">Risk</th>
                <th className="text-right px-4 py-3">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800/40">
              {!loading && filteredLogs.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center">
                    <div className="flex flex-col items-center gap-3">
                      <Shield className="h-8 w-8 text-gray-700" />
                      <p className="text-gray-500">
                        {logs.length === 0
                          ? 'No audit records yet. Run the Live Demo to populate forensic events.'
                          : 'No matching records for this filter.'}
                      </p>
                    </div>
                  </td>
                </tr>
              )}
              {filteredLogs.map((log) => (
                <tr
                  key={log.id}
                  onClick={() => setSelectedLog(log)}
                  className={`cursor-pointer hover:bg-gray-800/50 transition-colors ${
                    log.threat_level === 'blocked' ? 'bg-red-950/15' : ''
                  }`}
                >
                  <td className="px-4 py-3 text-gray-500 whitespace-nowrap">
                    {log.created_at ? formatDistanceToNow(new Date(log.created_at), { addSuffix: true }) : 'now'}
                  </td>
                  <td className="px-4 py-3 font-mono font-medium text-blue-400">{log.agent_name}</td>
                  <td className="px-4 py-3 max-w-xs truncate font-mono text-gray-300">
                    <span className="text-blue-500 font-bold mr-1.5">{log.method}</span>
                    {log.target_url}
                  </td>
                  <td className="px-4 py-3">
                    {(log.redacted_count ?? 0) > 0 ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-sky-900/40 text-sky-300 border border-sky-800">
                        <EyeOff className="h-3 w-3" /> Redacted
                      </span>
                    ) : (
                      <span
                        className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          log.threat_level === 'blocked'
                            ? 'bg-red-900/40 text-red-400 border border-red-800'
                            : log.threat_level === 'suspicious'
                            ? 'bg-amber-900/40 text-amber-400 border border-amber-800'
                            : 'bg-emerald-900/40 text-emerald-400 border border-emerald-800'
                        }`}
                      >
                        {log.shadow_mode && log.threat_level === 'suspicious' ? 'shadow flag' : log.threat_level}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-gray-400 max-w-sm truncate">
                    {log.threat_reason || 'All checks passed'}
                  </td>
                  <td className="px-4 py-3 text-right font-mono text-gray-300">{log.risk_score ?? 0}/100</td>
                  <td className="px-4 py-3 text-right text-gray-500 font-mono">{log.latency_ms}ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
