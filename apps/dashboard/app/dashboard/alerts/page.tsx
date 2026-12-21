'use client';

import { useEffect, useState, useCallback } from 'react';
import { Bell, Send, CheckCircle2, MessageSquare, Mail, AlertOctagon, Wifi, WifiOff, Loader2 } from 'lucide-react';
import { ADMIN_API_BASE, getAdminHeaders } from '@/lib/config';

export default function AlertsPage() {
  const [slackWebhook, setSlackWebhook] = useState('');
  const [alertEmail, setAlertEmail] = useState('');
  const [notifyOnBlock, setNotifyOnBlock] = useState(true);
  const [notifyOnSuspicious, setNotifyOnSuspicious] = useState(true);
  const [proxyOnline, setProxyOnline] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ success: boolean; message: string } | null>(null);
  const [savedMessage, setSavedMessage] = useState(false);

  const fetchConfig = useCallback(async () => {
    try {
      const res = await fetch(`${ADMIN_API_BASE}/alerts`, { headers: getAdminHeaders() });
      if (res.ok) {
        const data = await res.json();
        if (data.config) {
          setSlackWebhook(data.config.slackWebhook || '');
          setAlertEmail(data.config.alertEmail || '');
          setNotifyOnBlock(data.config.notifyOnBlock ?? true);
          setNotifyOnSuspicious(data.config.notifyOnSuspicious ?? true);
        }
        setProxyOnline(true);
      } else {
        setProxyOnline(false);
      }
    } catch {
      setProxyOnline(false);
    }
  }, []);

  useEffect(() => {
    fetchConfig();
  }, [fetchConfig]);

  const handleSave = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setSaving(true);
    try {
      const res = await fetch(`${ADMIN_API_BASE}/alerts`, {
        method: 'POST',
        headers: getAdminHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          slackWebhook,
          alertEmail,
          notifyOnBlock,
          notifyOnSuspicious,
        }),
      });
      if (res.ok) {
        setSavedMessage(true);
        setTimeout(() => setSavedMessage(false), 3000);
      }
    } catch {
      // ignore
    } finally {
      setSaving(false);
    }
  };

  const handleTestAlert = async () => {
    setTesting(true);
    setTestResult(null);

    // Save first to make sure current webhook is registered
    await fetch(`${ADMIN_API_BASE}/alerts`, {
      method: 'POST',
      headers: getAdminHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ slackWebhook, alertEmail, notifyOnBlock, notifyOnSuspicious }),
    });

    try {
      const res = await fetch(`${ADMIN_API_BASE}/alerts/test`, {
        method: 'POST',
        headers: getAdminHeaders(),
      });
      const data = await res.json();
      setTestResult(data);
    } catch (err: any) {
      setTestResult({ success: false, message: 'Could not connect to proxy to send alert' });
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <Bell className="h-6 w-6 text-blue-500" />
            Alert Channels & Dispatch Engine
          </h1>
          <p className="text-gray-400 text-sm mt-1">
            Configure real-time notifications on Slack, Discord, or Email whenever a threat is intercepted
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span className={`flex items-center gap-1.5 text-xs ${proxyOnline ? 'text-emerald-400' : 'text-red-400'}`}>
            {proxyOnline ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
            {proxyOnline ? 'Alert Dispatcher Online' : 'Proxy Offline'}
          </span>
          <button
            onClick={() => handleSave()}
            disabled={saving}
            className="bg-blue-600 hover:bg-blue-500 text-white text-xs px-4 py-2 rounded-lg font-medium transition-colors disabled:opacity-50"
          >
            {saving ? 'Saving...' : savedMessage ? '✓ Settings Saved!' : 'Save Configuration'}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Slack / Discord Config */}
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2 font-semibold text-sm text-white">
            <MessageSquare className="h-4 w-4 text-emerald-400" />
            Slack / Discord Webhook Integration
          </div>
          <p className="text-xs text-gray-400">
            Posts instant incident summaries with agent identifier, threat vector, and confidence score.
          </p>
          <div>
            <label className="block text-xs text-gray-400 mb-1">Incoming Webhook URL</label>
            <input
              type="text"
              placeholder="https://hooks.slack.com/services/..."
              value={slackWebhook}
              onChange={(e) => setSlackWebhook(e.target.value)}
              className="w-full bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500 font-mono"
            />
          </div>
          <div className="flex items-center gap-3 pt-1">
            <button
              onClick={handleTestAlert}
              disabled={testing || !slackWebhook.trim()}
              className="bg-gray-800 hover:bg-gray-700 text-white text-xs px-3 py-2 rounded-lg font-medium flex items-center gap-1.5 transition-colors disabled:opacity-40"
            >
              {testing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-blue-400" />
                  Testing Dispatch...
                </>
              ) : (
                <>
                  <Send className="h-3.5 w-3.5" />
                  Send Test Notification
                </>
              )}
            </button>
            {!slackWebhook.trim() && (
              <span className="text-[11px] text-gray-500">Paste webhook URL to test</span>
            )}
          </div>

          {testResult && (
            <div className={`p-3 rounded-lg text-xs font-mono flex items-start gap-2 ${
              testResult.success
                ? 'bg-emerald-950/40 border border-emerald-800 text-emerald-300'
                : 'bg-red-950/40 border border-red-800 text-red-300'
            }`}>
              {testResult.success ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-400 flex-shrink-0 mt-0.5" />
              ) : (
                <AlertOctagon className="h-4 w-4 text-red-400 flex-shrink-0 mt-0.5" />
              )}
              <span>{testResult.message}</span>
            </div>
          )}
        </div>

        {/* Email Alerts */}
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2 font-semibold text-sm text-white">
            <Mail className="h-4 w-4 text-blue-400" />
            Security Team Email Alerts
          </div>
          <p className="text-xs text-gray-400">
            Dispatches automated incident reports and critical threat logs straight to your inbox.
          </p>
          <div>
            <label className="block text-xs text-gray-400 mb-1">Recipient Email Address</label>
            <input
              type="email"
              placeholder="security@yourcompany.com"
              value={alertEmail}
              onChange={(e) => setAlertEmail(e.target.value)}
              className="w-full bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500"
            />
          </div>
          <p className="text-[11px] text-amber-400/80">
            Stored for webhook/alert configuration. SMTP/Resend email dispatch is planned for v0.3 — use Slack or Discord webhooks today (native embed formats supported &amp; SSRF-guarded).
          </p>
        </div>
      </div>

      {/* Triggers */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl p-5 space-y-3">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <AlertOctagon className="h-4 w-4 text-amber-400" />
          Active Alert Triggers
        </h3>
        <div className="space-y-2 pt-1 text-xs">
          <label className="flex items-center gap-2.5 cursor-pointer text-gray-300">
            <input
              type="checkbox"
              checked={notifyOnBlock}
              onChange={(e) => setNotifyOnBlock(e.target.checked)}
              className="rounded accent-blue-600 bg-gray-950"
            />
            <span>Trigger notification immediately on any <strong>BLOCKED</strong> security violation</span>
          </label>
          <label className="flex items-center gap-2.5 cursor-pointer text-gray-300">
            <input
              type="checkbox"
              checked={notifyOnSuspicious}
              onChange={(e) => setNotifyOnSuspicious(e.target.checked)}
              className="rounded accent-blue-600 bg-gray-950"
            />
            <span>Trigger notification on <strong>SUSPICIOUS</strong> anomalies exceeding threshold</span>
          </label>
        </div>
      </div>
    </div>
  );
}
