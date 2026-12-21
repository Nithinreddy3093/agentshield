import { NextRequest, NextResponse } from 'next/server';

const ALLOWED_ROOT_PATHS = new Set([
  'stats',
  'recent-logs',
  'agents',
  'rules',
  'rules-threshold',
  'alerts',
  'inspect',
  'demo',
]);

function getProxyBaseUrl(): string {
  return (process.env.PROXY_URL || process.env.NEXT_PUBLIC_PROXY_URL || 'http://localhost:4000').replace(/\/$/, '');
}

async function handleProxy(req: NextRequest, context: { params: { path: string[] } }) {
  const segments = context.params.path || [];
  if (segments.length === 0 || !ALLOWED_ROOT_PATHS.has(segments[0])) {
    return NextResponse.json({ error: 'Forbidden admin path' }, { status: 403 });
  }

  // Prevent path traversal
  if (segments.some((s) => s === '..' || s.includes('/') || s.includes('\\'))) {
    return NextResponse.json({ error: 'Invalid path segment' }, { status: 400 });
  }

  const proxyUrl = getProxyBaseUrl();
  const targetPath = segments.map((s) => encodeURIComponent(s)).join('/');
  const search = req.nextUrl.search || '';
  const url = `${proxyUrl}/proxy/${targetPath}${search}`;

  const headers: Record<string, string> = {};
  const adminKey = process.env.ADMIN_API_KEY;
  if (adminKey) {
    headers['x-agentshield-admin-key'] = adminKey;
  }

  const contentType = req.headers.get('content-type');
  if (contentType) {
    headers['content-type'] = contentType;
  }

  try {
    const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
    const body = hasBody ? await req.text() : undefined;

    const upstream = await fetch(url, {
      method: req.method,
      headers,
      body: hasBody && body ? body : undefined,
      cache: 'no-store',
    });

    const text = await upstream.text();
    const resContentType = upstream.headers.get('content-type') || 'application/json';
    return new NextResponse(text, {
      status: upstream.status,
      headers: { 'content-type': resContentType },
    });
  } catch (err: any) {
    return NextResponse.json(
      { error: 'Unable to reach AgentShield proxy', details: err?.message || String(err) },
      { status: 502 }
    );
  }
}

export const GET = handleProxy;
export const POST = handleProxy;
export const PUT = handleProxy;
export const DELETE = handleProxy;
export const PATCH = handleProxy;
