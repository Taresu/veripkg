export const CANONICAL_ORIGIN = 'https://veripkg.thales-salata.dev';

const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "frame-src 'none'",
  "form-action 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "script-src-attr 'none'",
  "style-src 'self'",
  "style-src-attr 'none'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "worker-src 'none'",
].join('; ');

export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy': CONTENT_SECURITY_POLICY,
  'Permissions-Policy': 'camera=(), geolocation=(), microphone=(), payment=(), usb=()',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
});

// HSTS is HTTPS-only by spec: sending it over plain HTTP is ignored by
// browsers, so it is applied only when the request arrived over HTTPS.
const HSTS_HEADER = ['Strict-Transport-Security', 'max-age=31536000; includeSubDomains'];

function withSecurityHeaders(response, overrides = {}) {
  // Stream the response body directly instead of buffering in memory.
  const secured = new Response(response.body, response);
  for (const [name, value] of Object.entries(overrides)) {
    secured.headers.set(name, value);
  }
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    secured.headers.set(name, value);
  }
  return secured;
}

// applySecurityHeaders is withSecurityHeaders plus HSTS on HTTPS requests.
// Workers always terminate TLS in front of the script, so request.url scheme
// is the reliable signal; local `wrangler dev` over http:// stays HSTS-free.
function applySecurityHeaders(request, response, overrides = {}) {
  const secured = withSecurityHeaders(response, overrides);
  if (request.url.startsWith('https://')) {
    secured.headers.set(HSTS_HEADER[0], HSTS_HEADER[1]);
  }
  return secured;
}

function isSafeAssetPath(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return { ok: false, status: 400 };
  }

  if (decoded.includes('\0') || decoded.includes('\\')) {
    return { ok: false, status: 404 };
  }

  const segments = decoded.split('/');
  for (const segment of segments) {
    if (segment === '.' || segment === '..' || segment.startsWith('.')) {
      return { ok: false, status: 404 };
    }
  }

  return { ok: true };
}

function plainTextError(request, message, status, extraHeaders = {}) {
  return applySecurityHeaders(
    request,
    new Response(message, {
      status,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', ...extraHeaders },
    }),
  );
}

export default {
  async fetch(request, env) {
    try {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return plainTextError(request, 'Method Not Allowed', 405, { Allow: 'GET, HEAD' });
      }

      const url = new URL(request.url);

      if (url.pathname === '/index.html') {
        return applySecurityHeaders(
          request,
          new Response(null, {
            status: 301,
            headers: { Location: '/' },
          }),
        );
      }

      if (url.pathname === '/veripkg' || url.pathname.startsWith('/veripkg/')) {
        return applySecurityHeaders(
          request,
          new Response(null, {
            status: 301,
            headers: { Location: `${CANONICAL_ORIGIN}/` },
          }),
        );
      }

      const pathCheck = isSafeAssetPath(url.pathname);
      if (!pathCheck.ok) {
        return plainTextError(request, pathCheck.status === 400 ? 'Bad Request' : 'Not Found', pathCheck.status);
      }

      if (!env?.ASSETS || typeof env.ASSETS.fetch !== 'function') {
        return plainTextError(request, 'Service unavailable', 503);
      }

      const upstream = await env.ASSETS.fetch(request);
      return applySecurityHeaders(request, upstream);
    } catch (error) {
      let pathname = '';
      try {
        pathname = new URL(request.url).pathname;
      } catch {
        pathname = '';
      }
      console.error(
        JSON.stringify({
          message: 'worker_error',
          path: pathname,
          error: error instanceof Error ? error.message : String(error),
        }),
      );
      return plainTextError(request, 'Internal server error', 500);
    }
  },
};
