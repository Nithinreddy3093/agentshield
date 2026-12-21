import { NextRequest, NextResponse } from 'next/server';

function getProxyBaseUrl(): string {
  return (process.env.PROXY_URL || process.env.NEXT_PUBLIC_PROXY_URL || 'http://localhost:4000').replace(/\/$/, '');
}

/**
 * Server-side relay for the built-in Live Demo & Quick Testbench.
 * Keeps the organization API key strictly on the server while routing
 * demo traffic through /proxy/mock/chat/completions (with full Supabase audit logging).
 */
export async function POST(req: NextRequest) {
  const proxyUrl = getProxyBaseUrl();
  const apiKey = process.env.DEMO_ORG_API_KEY || process.env.AGENTSHIELD_API_KEY || 'as_demo_key';
  const agentName = req.headers.get('x-agent-name') || 'demo-bot';

  try {
    const payload = await req.text();
    const upstream = await fetch(`${proxyUrl}/proxy/mock/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-agentshield-key': apiKey,
        'x-agent-name': agentName,
      },
      body: payload,
      cache: 'no-store',
    });

    const data = await upstream.text();
    return new NextResponse(data, {
      status: upstream.status,
      headers: {
        'content-type': upstream.headers.get('content-type') || 'application/json',
      },
    });
  } catch (err: any) {
    return NextResponse.json(
      { error: 'Unable to reach AgentShield proxy', details: err?.message || String(err) },
      { status: 502 }
    );
  }
}
