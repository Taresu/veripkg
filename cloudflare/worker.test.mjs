import assert from 'node:assert/strict';
import test from 'node:test';

import worker, { BASE_PATH, SECURITY_HEADERS } from './worker.js';

function assertSecurityHeaders(response) {
  for (const [name, expected] of Object.entries(SECURITY_HEADERS)) {
    assert.equal(
      response.headers.get(name),
      expected,
      `${name} must match strict security policy`,
    );
  }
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
              'Content-Type': url.pathname.endsWith('.css')
                ? 'text/css; charset=utf-8'
                : 'text/html; charset=utf-8',
              ETag: '"test-etag"',
            },
          });
        },
      },
    },
  };
}

test('redirects /veripkg and /veripkg/index.html canonically to /veripkg/', async () => {
  for (const pathname of [BASE_PATH, `${BASE_PATH}/index.html`]) {
    const { env, seenPaths } = createEnv();
    const response = await worker.fetch(new Request(`https://thales-salata.dev${pathname}`), env);
    assert.equal(response.status, 301);
    assert.equal(response.headers.get('location'), `${BASE_PATH}/`);
    assert.deepEqual(seenPaths, []);
    assertSecurityHeaders(response);
  }
});

test('strips /veripkg prefix for mounted HTML and static assets while preserving metadata', async () => {
  const { env, seenPaths } = createEnv();

  const htmlRes = await worker.fetch(new Request('https://thales-salata.dev/veripkg/'), env);
  assert.equal(htmlRes.status, 200);
  assert.equal(htmlRes.headers.get('content-type'), 'text/html; charset=utf-8');
  assert.equal(htmlRes.headers.get('etag'), '"test-etag"');
  assert.equal(await htmlRes.text(), 'asset-ok');
  assertSecurityHeaders(htmlRes);

  const cssRes = await worker.fetch(
    new Request('https://thales-salata.dev/veripkg/styles.css'),
    env,
  );
  assert.equal(cssRes.status, 200);
  assert.equal(cssRes.headers.get('content-type'), 'text/css; charset=utf-8');
  assert.equal(await cssRes.text(), 'asset-ok');
  assertSecurityHeaders(cssRes);

  assert.deepEqual(seenPaths, ['/', '/styles.css']);
});

test('passes direct root paths through unchanged (e.g., workers.dev)', async () => {
  const { env, seenPaths } = createEnv();

  const rootRes = await worker.fetch(new Request('https://veripkg.example.workers.dev/'), env);
  assert.equal(rootRes.status, 200);
  assertSecurityHeaders(rootRes);

  const jsRes = await worker.fetch(
    new Request('https://veripkg.example.workers.dev/app.js'),
    env,
  );
  assert.equal(jsRes.status, 200);
  assertSecurityHeaders(jsRes);

  assert.deepEqual(seenPaths, ['/', '/app.js']);
});

test('rewrites relative same-origin redirects under /veripkg/ without rewriting protocol-relative URLs', async () => {
  const relEnv = createEnv(
    () =>
      new Response(null, {
        status: 307,
        headers: { Location: '/docs/' },
      }),
  );
  const relRes = await worker.fetch(new Request('https://thales-salata.dev/veripkg/docs'), relEnv.env);
  assert.equal(relRes.status, 307);
  assert.equal(relRes.headers.get('location'), '/veripkg/docs/');
  assertSecurityHeaders(relRes);

  const protoRelEnv = createEnv(
    () =>
      new Response(null, {
        status: 302,
        headers: { Location: '//evil.example/phish' },
      }),
  );
  const protoRelRes = await worker.fetch(
    new Request('https://thales-salata.dev/veripkg/redirect'),
    protoRelEnv.env,
  );
  assert.equal(protoRelRes.status, 302);
  assert.equal(protoRelRes.headers.get('location'), '//evil.example/phish');
  assertSecurityHeaders(protoRelRes);
});

test('rejects non-GET/HEAD requests with 405 and security headers', async () => {
  const { env, seenPaths } = createEnv();
  const response = await worker.fetch(
    new Request('https://thales-salata.dev/veripkg/', { method: 'POST' }),
    env,
  );
  assert.equal(response.status, 405);
  assert.equal(response.headers.get('allow'), 'GET, HEAD');
  assert.deepEqual(seenPaths, []);
  assertSecurityHeaders(response);
});

test('blocks dotfiles, encoded path traversal, and malformed percent-encoding before touching ASSETS', async () => {
  const cases = [
    ['/veripkg/.nojekyll', 404],
    ['/veripkg/..%2fgo.mod', 404],
    ['/veripkg/%2e%2e%2fgo.mod', 404],
    ['/veripkg/sub/..%5cgo.mod', 404],
    ['/veripkg/%00', 404],
    ['/veripkg/%E0%A4%A', 400],
  ];

  for (const [pathname, expectedStatus] of cases) {
    const { env, seenPaths } = createEnv();
    const response = await worker.fetch(new Request(`https://thales-salata.dev${pathname}`), env);
    assert.equal(response.status, expectedStatus, `${pathname} must return ${expectedStatus}`);
    assert.deepEqual(seenPaths, [], `${pathname} must not invoke ASSETS.fetch`);
    assertSecurityHeaders(response);
  }
});

test('fails closed with 503 when ASSETS binding is missing and 500 when ASSETS throws', async () => {
  const missingRes = await worker.fetch(new Request('https://thales-salata.dev/veripkg/'), {});
  assert.equal(missingRes.status, 503);
  assertSecurityHeaders(missingRes);

  const throwingEnv = {
    ASSETS: {
      async fetch() {
        throw new Error('simulated failure');
      },
    },
  };
  const errRes = await worker.fetch(new Request('https://thales-salata.dev/veripkg/'), throwingEnv);
  assert.equal(errRes.status, 500);
  assertSecurityHeaders(errRes);
});
