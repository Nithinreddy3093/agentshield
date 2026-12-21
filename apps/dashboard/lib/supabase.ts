import { createClient } from '@supabase/supabase-js';

// Client-side Supabase client (uses anon key)
export function createBrowserClient() {
  return createClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!
  );
}

// Server-side Supabase client (uses service role key if provided, otherwise anon key)
export function createServerClient() {
  return createClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!
  );
}

export type AuditLog = {
  id: string;
  org_id: string;
  agent_id: string | null;
  agent_name: string;
  action_type: 'api_call' | 'llm_call' | 'db_query' | 'file_write' | 'unknown';
  target_url: string;
  method: string;
  threat_level: 'safe' | 'suspicious' | 'blocked';
  threat_type: string | null;
  threat_reason: string | null;
  confidence_score: number;
  blocked: boolean;
  latency_ms: number;
  response_status: number | null;
  created_at: string;
};

export type Agent = {
  id: string;
  org_id: string;
  name: string;
  description: string | null;
  status: 'active' | 'paused' | 'blocked';
  total_requests: number;
  blocked_requests: number;
  last_seen_at: string | null;
  created_at: string;
};
