import { NextResponse } from 'next/server';

function getProxyBaseUrl(): string {
  return (process.env.PROXY_URL || process.env.NEXT_PUBLIC_PROXY_URL || 'http://localhost:4000').replace(/\/$/, '');
}

export async function GET() {
  try {
    const upstream = await fetch(`${getProxyBaseUrl()}/health`, { cache: 'no-store' });
    const data = await upstream.text();
    return new NextResponse(data, {
      status: upstream.status,
      headers: { 'content-type': upstream.headers.get('content-type') || 'application/json' },
    });
  } catch (err: any) {
    return NextResponse.json(
      { status: 'offline', error: err?.message || String(err) },
      { status: 502 }
    );
  }
}
