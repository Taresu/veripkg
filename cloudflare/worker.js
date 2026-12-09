export const BASE_PATH = '/veripkg';

const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "frame-src 'none'",
  "form-action 'none'",
  "script-src 'self'",
  "script-src-attr 'none'",
  "style-src 'self'",
  "style-src-attr 'none'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'none'",
  "worker-src 'none'",
].join('; ');

export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy': CONTENT_SECURITY_POLICY,
  'Permissions-Policy': 'camera=(), geolocation=(), microphone=(), payment=(), usb=()',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
});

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

function plainTextError(message, status, extraHeaders = {}) {
  return withSecurityHeaders(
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
        return plainTextError('Method Not Allowed', 405, { Allow: 'GET, HEAD' });
      }

      const url = new URL(request.url);

      if (url.pathname === BASE_PATH || url.pathname === `${BASE_PATH}/index.html`) {
        return withSecurityHeaders(
          new Response(null, {
            status: 301,
            headers: { Location: `${BASE_PATH}/` },
          }),
        );
      }

      const isMounted = url.pathname.startsWith(`${BASE_PATH}/`);
      const assetPath = isMounted ? url.pathname.slice(BASE_PATH.length) : url.pathname;

      const pathCheck = isSafeAssetPath(assetPath);
      if (!pathCheck.ok) {
        return plainTextError(pathCheck.status === 400 ? 'Bad Request' : 'Not Found', pathCheck.status);
      }

      if (!env?.ASSETS || typeof env.ASSETS.fetch !== 'function') {
        return plainTextError('Service unavailable', 503);
      }

      const assetUrl = new URL(url.href);
      assetUrl.pathname = assetPath;

      const upstream = await env.ASSETS.fetch(
        new Request(assetUrl, {
          method: request.method,
          headers: request.headers,
        }),
      );

      const overrides = {};
      if (isMounted && upstream.status >= 300 && upstream.status < 400) {
        const location = upstream.headers.get('Location');
        if (
          location &&
          location.startsWith('/') &&
          !location.startsWith('//') &&
          !location.startsWith(`${BASE_PATH}/`)
        ) {
          overrides.Location = `${BASE_PATH}${location}`;
        }
      }

      return withSecurityHeaders(upstream, overrides);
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
      return plainTextError('Internal server error', 500);
    }
  },
};
