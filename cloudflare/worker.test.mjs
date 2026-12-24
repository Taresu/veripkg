import assert from 'node:assert/strict';
import test from 'node:test';

import worker, { CANONICAL_ORIGIN, SECURITY_HEADERS } from './worker.js';

function assertSecurityHeaders(response) {
  for (const [name, expected] of Object.entries(SECURITY_HEADERS)) {
    assert.equal(
      response.headers.get(name),
      expected,
      `${name} must match strict security policy`,
    );
  }
}

function contentTypeFor(pathname) {
  if (pathname.endsWith('.css')) return 'text/css; charset=utf-8';
  if (pathname.endsWith('.js')) return 'text/javascript; charset=utf-8';
  if (pathname.endsWith('.wasm')) return 'application/wasm';
  if (pathname.endsWith('.xml')) return 'application/xml; charset=utf-8';
  if (pathname.endsWith('.txt')) return 'text/plain; charset=utf-8';
  return 'text/html; charset=utf-8';
}

function createEnv(handler) {
  const seenPaths = [];
  return {
    seenPaths,
    env: {
      ASSETS: {
        async fetch(request) {
          const url = new URL(request.url);
          seenPaths.push(url.pathname);
          if (handler) return handler(request, url);
          return new Response('asset-ok', {
            status: 200,
            headers: {
              'Content-Type': contentTypeFor(url.pathname),
              ETag: '"test-etag"',
            },
          });
        },
      },
    },
  };
}

test('serves root HTML, stylesheets, WASM runtime, robots.txt, and sitemap.xml with security headers', async () => {
  const { env, seenPaths } = createEnv();

  for (const [pathname, expectedType] of [
    ['/', 'text/html; charset=utf-8'],
    ['/styles.css', 'text/css; charset=utf-8'],
    ['/wasm_exec.js', 'text/javascript; charset=utf-8'],
    ['/veripkg.wasm', 'application/wasm'],
    ['/robots.txt', 'text/plain; charset=utf-8'],
    ['/sitemap.xml', 'application/xml; charset=utf-8'],
  ]) {
    const response = await worker.fetch(new Request(`${CANONICAL_ORIGIN}${pathname}`), env);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('content-type'), expectedType);
    assert.equal(response.headers.get('etag'), '"test-etag"');
    assert.equal(await response.text(), 'asset-ok');
    assertSecurityHeaders(response);
  }

  assert.deepEqual(seenPaths, ['/', '/styles.css', '/wasm_exec.js', '/veripkg.wasm', '/robots.txt', '/sitemap.xml']);
});

test('sends HSTS over HTTPS and omits it over plain HTTP', async () => {
  const hsts = 'max-age=31536000; includeSubDomains';

  for (const pathname of ['/', '/index.html', '/veripkg/x', '/missing-dotfile']) {
    const { env } = createEnv();
    const secure = await worker.fetch(new Request(`${CANONICAL_ORIGIN}${pathname}`), env);
    assert.equal(secure.headers.get('strict-transport-security'), hsts, `${pathname} over https must set HSTS`);
  }

  // Plain HTTP (e.g. `wrangler dev`) must not pin HSTS in the browser.
  const { env } = createEnv();
  const insecure = await worker.fetch(new Request(`http://localhost:8787/`), env);
  assert.equal(insecure.status, 200);
  assert.equal(insecure.headers.get('strict-transport-security'), null);
  assertSecurityHeaders(insecure);
});

test('redirects /index.html canonically to /', async () => {
  const { env, seenPaths } = createEnv();
  const response = await worker.fetch(new Request(`${CANONICAL_ORIGIN}/index.html`), env);
  assert.equal(response.status, 301);
  assert.equal(response.headers.get('location'), '/');
  assert.deepEqual(seenPaths, []);
  assertSecurityHeaders(response);
});

test('redirects legacy /veripkg paths to canonical subdomain origin', async () => {
  for (const pathname of ['/veripkg', '/veripkg/', '/veripkg/styles.css']) {
    const { env, seenPaths } = createEnv();
    const response = await worker.fetch(
      new Request(`https://thales-salata.dev${pathname}`),
      env,
    );
    assert.equal(response.status, 301);
    assert.equal(response.headers.get('location'), `${CANONICAL_ORIGIN}/`);
    assert.deepEqual(seenPaths, []);
    assertSecurityHeaders(response);
  }
});

test('rejects non-GET/HEAD requests with 405 and security headers', async () => {
  const { env, seenPaths } = createEnv();
  const response = await worker.fetch(
    new Request(`${CANONICAL_ORIGIN}/`, { method: 'POST' }),
    env,
  );
  assert.equal(response.status, 405);
  assert.equal(response.headers.get('allow'), 'GET, HEAD');
  assert.deepEqual(seenPaths, []);
  assertSecurityHeaders(response);
});

test('blocks dotfiles, encoded path traversal, and malformed percent-encoding before touching ASSETS', async () => {
  const cases = [
    ['/.well-known/security.txt', 404],
    ['/.git/config', 404],
    ['/..%2fgo.mod', 404],
    ['/%2e%2e%2fgo.mod', 404],
    ['/sub/..%5cgo.mod', 404],
    ['/%00', 404],
    ['/%E0%A4%A', 400],
  ];

  for (const [pathname, expectedStatus] of cases) {
    const { env, seenPaths } = createEnv();
    const response = await worker.fetch(new Request(`${CANONICAL_ORIGIN}${pathname}`), env);
    assert.equal(response.status, expectedStatus, `${pathname} must return ${expectedStatus}`);
    assert.deepEqual(seenPaths, [], `${pathname} must not invoke ASSETS.fetch`);
    assertSecurityHeaders(response);
  }
});

test('fails closed with 503 when ASSETS binding is missing and 500 when ASSETS throws', async () => {
  const missingRes = await worker.fetch(new Request(`${CANONICAL_ORIGIN}/`), {});
  assert.equal(missingRes.status, 503);
  assertSecurityHeaders(missingRes);

  const throwingEnv = {
    ASSETS: {
      async fetch() {
        throw new Error('simulated failure');
      },
    },
  };
  const errRes = await worker.fetch(new Request(`${CANONICAL_ORIGIN}/`), throwingEnv);
  assert.equal(errRes.status, 500);
  assertSecurityHeaders(errRes);
});
