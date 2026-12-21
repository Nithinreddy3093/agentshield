'use client';

import { useEffect, useState, useCallback } from 'react';
import { Bot, Shield, ShieldAlert, Plus, Power, Eye, Activity, Wifi, WifiOff, Clock } from 'lucide-react';
import { formatDistanceToNow } from 'date-fns';
import { ADMIN_API_BASE, getAdminHeaders } from '@/lib/config';

interface AgentItem {
  name: string;
  description: string;
  status: 'active' | 'quarantined' | 'monitoring';
  totalRequests: number;
  blockedRequests: number;
  suspiciousRequests?: number;
  redactedRequests?: number;
  trustScore?: number;
  lastActive: string;
  registeredAt: string;
}

export default function AgentsPage() {
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [proxyOnline, setProxyOnline] = useState(false);
  const [loading, setLoading] = useState(true);
  const [showModal, setShowModal] = useState(false);
  const [newAgentName, setNewAgentName] = useState('');
  const [newAgentDesc, setNewAgentDesc] = useState('');
  const [actionPending, setActionPending] = useState<string | null>(null);

  const loadAgents = useCallback(async () => {
    try {
      const res = await fetch(`${ADMIN_API_BASE}/agents`, { headers: getAdminHeaders() });
      if (res.ok) {
        const data = await res.json();
        setAgents(data.agents || []);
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
    loadAgents();
    // Refresh every 5 seconds for live stats
    const interval = setInterval(loadAgents, 5000);
    return () => clearInterval(interval);
  }, [loadAgents]);

  const setStatus = async (agent: AgentItem, action: 'quarantine' | 'activate' | 'monitor') => {
    setActionPending(agent.name);
    const nextStatus = action === 'quarantine' ? 'quarantined' : action === 'monitor' ? 'monitoring' : 'active';

    // Optimistic update
    setAgents((prev) =>
      prev.map((a) => (a.name === agent.name ? { ...a, status: nextStatus } : a))
    );

    try {
      await fetch(`${ADMIN_API_BASE}/agents/${encodeURIComponent(agent.name)}/${action}`, {
        method: 'POST',
        headers: getAdminHeaders(),
      });
      await loadAgents();
    } catch {
      // Keep optimistic update
    } finally {
      setActionPending(null);
    }
  };

  const handleCreateAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAgentName.trim()) return;

    const formattedName = newAgentName.toLowerCase().replace(/\s+/g, '-');
    const desc = newAgentDesc || 'Manually registered AI agent';

    try {
      const res = await fetch(`${ADMIN_API_BASE}/agents`, {
        method: 'POST',
        headers: getAdminHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ name: formattedName, description: desc }),
      });
      if (res.ok) {
        await loadAgents();
      }
    } catch {
      // If proxy offline, optimistically show it
      const newAgent: AgentItem = {
        name: formattedName,
        description: desc,
        status: 'active',
        totalRequests: 0,
        blockedRequests: 0,
        lastActive: new Date().toISOString(),
        registeredAt: new Date().toISOString(),
      };
      setAgents((prev) => [newAgent, ...prev]);
    }

    setNewAgentName('');
    setNewAgentDesc('');
    setShowModal(false);
  };

  const blockRate = (agent: AgentItem) =>
    agent.totalRequests > 0 ? Math.round((agent.blockedRequests / agent.totalRequests) * 100) : 0;

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <Bot className="h-6 w-6 text-blue-500" />
            AI Agents Fleet & Kill-Switch Controls
          </h1>
          <p className="text-gray-400 text-sm mt-1">
            Live registry — agents appear automatically when they route traffic through AgentShield
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className={`flex items-center gap-1.5 text-xs ${proxyOnline ? 'text-emerald-400' : 'text-red-400'}`}>
            {proxyOnline ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
            {proxyOnline ? `${agents.length} agent${agents.length !== 1 ? 's' : ''} registered` : 'Proxy offline'}
          </div>
          <button
            onClick={() => setShowModal(true)}
            className="bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded-lg text-sm font-medium flex items-center gap-2 transition-colors shadow-sm"
          >
            <Plus className="h-4 w-4" />
            Register Agent
          </button>
        </div>
      </div>

      {/* How agents get registered */}
      {agents.length === 0 && !loading && (
        <div className="bg-blue-950/20 border border-blue-900/40 rounded-xl p-6 space-y-4">
          <div className="flex items-start gap-3">
            <Shield className="h-5 w-5 text-blue-400 mt-0.5 flex-shrink-0" />
            <div>
              <h3 className="text-blue-300 font-semibold text-sm">No agents registered yet</h3>
              <p className="text-blue-400/70 text-xs mt-1">
                Agents appear here automatically when they route their first request through AgentShield.
                Use the testbench on the Console page, or integrate using the SDK:
              </p>
            </div>
          </div>
          <div className="bg-gray-950 rounded-lg p-4 border border-gray-800">
            <p className="text-xs text-gray-500 mb-2">Quick integration — add 2 headers to your AI calls:</p>
            <pre className="text-xs text-emerald-300 font-mono leading-relaxed">{`fetch('http://localhost:4000/proxy/openai/chat/completions', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'x-agentshield-key': 'as_demo_key',   // Your API key
    'x-agent-name': 'my-agent-name',       // Identifies this agent
  },
  body: JSON.stringify({ model: 'gpt-4', messages: [...] })
})`}</pre>
          </div>
          <p className="text-xs text-gray-500">
            Or click <strong className="text-gray-300">Register Agent</strong> above to pre-register an agent manually.
          </p>
        </div>
      )}

      {loading && (
        <div className="text-center py-16 text-gray-500">
          <Bot className="h-8 w-8 mx-auto mb-3 animate-pulse text-gray-700" />
          Connecting to proxy...
        </div>
      )}

      {/* Agents Grid */}
      {agents.length > 0 && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {agents.map((agent) => (
            <div
              key={agent.name}
              className={`border rounded-xl p-5 bg-gray-900 transition-all shadow-sm ${
                agent.status === 'quarantined'
                  ? 'border-red-800/80 bg-red-950/20'
                  : agent.status === 'monitoring'
                  ? 'border-blue-800/50'
                  : 'border-gray-800 hover:border-gray-700'
              }`}
            >
              <div className="flex items-start justify-between mb-3">
                <div className="flex items-center gap-3">
                  <div
                    className={`p-2 rounded-lg ${
                      agent.status === 'quarantined'
                        ? 'bg-red-900/30 text-red-400'
                        : agent.status === 'monitoring'
                        ? 'bg-blue-900/30 text-blue-400'
                        : 'bg-emerald-900/20 text-emerald-400'
                    }`}
                  >
                    <Bot className="h-5 w-5" />
                  </div>
                  <div>
                    <h3 className="font-semibold text-white font-mono text-sm">{agent.name}</h3>
                    <div className="flex items-center gap-1 text-xs text-gray-500 mt-0.5">
                      <Clock className="h-3 w-3" />
                      {agent.lastActive ? formatDistanceToNow(new Date(agent.lastActive), { addSuffix: true }) : 'Never'}
                    </div>
                  </div>
                </div>

                {/* Status Badge */}
                <span
                  className={`text-xs px-2.5 py-1 rounded-full font-medium flex items-center gap-1.5 ${
                    agent.status === 'active'
                      ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                      : agent.status === 'monitoring'
                      ? 'bg-blue-950 text-blue-400 border border-blue-800'
                      : 'bg-red-950 text-red-400 border border-red-800 animate-pulse font-bold'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      agent.status === 'active'
                        ? 'bg-emerald-400'
                        : agent.status === 'monitoring'
                        ? 'bg-blue-400'
                        : 'bg-red-400'
                    }`}
                  />
                  {agent.status.toUpperCase()}
                </span>
              </div>

              <p className="text-gray-400 text-xs mb-4 line-clamp-2">{agent.description}</p>

              {/* Metrics */}
              <div className="grid grid-cols-4 gap-2 bg-gray-950/60 rounded-lg p-3 border border-gray-800/60 mb-4 text-xs">
                <div>
                  <span className="text-gray-500 block">Trust</span>
                  <span
                    className={`font-bold text-sm font-mono ${
                      (agent.trustScore ?? 100) >= 80
                        ? 'text-emerald-400'
                        : (agent.trustScore ?? 100) >= 40
                        ? 'text-amber-400'
                        : 'text-red-400'
                    }`}
                  >
                    {agent.trustScore ?? 100}
                  </span>
                </div>
                <div>
                  <span className="text-gray-500 block">Requests</span>
                  <span className="font-semibold text-gray-200 text-sm">{agent.totalRequests}</span>
                </div>
                <div>
                  <span className="text-gray-500 block">Blocked</span>
                  <span className={`font-semibold text-sm ${agent.blockedRequests > 0 ? 'text-red-400' : 'text-gray-400'}`}>
                    {agent.blockedRequests}
                  </span>
                </div>
                <div>
                  <span className="text-gray-500 block">Block Rate</span>
                  <span className={`font-semibold text-sm ${blockRate(agent) > 20 ? 'text-red-400' : blockRate(agent) > 5 ? 'text-amber-400' : 'text-gray-400'}`}>
                    {blockRate(agent)}%
                  </span>
                </div>
              </div>
              <div className="h-1.5 bg-gray-800 rounded-full overflow-hidden mb-4">
                <div
                  className={`h-full transition-all ${
                    (agent.trustScore ?? 100) >= 80
                      ? 'bg-emerald-500'
                      : (agent.trustScore ?? 100) >= 40
                      ? 'bg-amber-500'
                      : 'bg-red-500'
                  }`}
                  style={{ width: `${agent.trustScore ?? 100}%` }}
                />
              </div>

              {/* Action Bar */}
              <div className="flex items-center justify-between pt-2 border-t border-gray-800/60 text-xs gap-2">
                <span className="text-gray-500 font-mono truncate">
                  <code className="text-blue-300">x-agent-name: {agent.name}</code>
                </span>
                <div className="flex gap-1.5 flex-shrink-0">
                  {agent.status !== 'monitoring' && (
                    <button
                      onClick={() => setStatus(agent, 'monitor')}
                      disabled={actionPending === agent.name}
                      className="px-2.5 py-1.5 rounded-lg font-medium flex items-center gap-1 transition-colors bg-blue-900/30 text-blue-400 hover:bg-blue-900/50 border border-blue-800 disabled:opacity-50"
                      title="Set to monitoring mode"
                    >
                      <Eye className="h-3 w-3" />
                    </button>
                  )}
                  <button
                    onClick={() => setStatus(agent, agent.status === 'quarantined' ? 'activate' : 'quarantine')}
                    disabled={actionPending === agent.name}
                    className={`px-2.5 py-1.5 rounded-lg font-medium flex items-center gap-1.5 transition-colors disabled:opacity-50 ${
                      agent.status === 'quarantined'
                        ? 'bg-emerald-900/30 text-emerald-400 hover:bg-emerald-900/50 border border-emerald-800'
                        : 'bg-red-900/30 text-red-400 hover:bg-red-900/50 border border-red-800'
                    }`}
                  >
                    <Power className="h-3 w-3" />
                    {agent.status === 'quarantined' ? 'Restore' : 'Kill'}
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Registration Modal */}
      {showModal && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-gray-900 border border-gray-800 rounded-xl max-w-md w-full p-6 space-y-4 shadow-xl">
            <h2 className="text-lg font-bold flex items-center gap-2">
              <Plus className="h-5 w-5 text-blue-500" />
              Register AI Agent
            </h2>
            <p className="text-xs text-gray-400">
              Pre-register an agent before it makes its first call. It will also auto-register on first proxy hit.
            </p>
            <form onSubmit={handleCreateAgent} className="space-y-4">
              <div>
                <label className="block text-xs text-gray-400 mb-1">Agent Identifier Name</label>
                <input
                  type="text"
                  placeholder="e.g. data-analyst-agent"
                  value={newAgentName}
                  onChange={(e) => setNewAgentName(e.target.value)}
                  className="w-full bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500"
                  required
                />
              </div>
              <div>
                <label className="block text-xs text-gray-400 mb-1">Description / Allowed Role</label>
                <textarea
                  placeholder="What is this agent intended to do?"
                  value={newAgentDesc}
                  onChange={(e) => setNewAgentDesc(e.target.value)}
                  className="w-full bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500 h-20"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowModal(false)}
                  className="px-4 py-2 rounded-lg text-sm text-gray-400 hover:text-white"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded-lg text-sm font-medium"
                >
                  Register
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
