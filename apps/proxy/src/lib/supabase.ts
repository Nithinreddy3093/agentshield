import { createClient, SupabaseClient } from '@supabase/supabase-js';
import { logger } from '../middleware/logger';

let supabaseInstance: SupabaseClient | null = null;
let warnedMissingKey = false;

export function getSupabase(): SupabaseClient | null {
  if (supabaseInstance) return supabaseInstance;

  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_KEY;

  if (!url || url.includes('your_supabase_url') || !key || key.includes('your_supabase_service_role_key')) {
    if (!warnedMissingKey) {
      logger.warn('ℹ️ SUPABASE_SERVICE_KEY not set in apps/proxy/.env. Running with fast in-memory store for demo!');
      warnedMissingKey = true;
    }
    return null;
  }

  supabaseInstance = createClient(url, key, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });

  return supabaseInstance;
}
