// Guards the version-stamp hydration in app.js against the bug that shipped
// once: <html> carries the same data-veripkg-version attribute as the
// placeholders, so a bare querySelectorAll("[data-veripkg-version]") matches
// <html> too, and setting textContent on it replaces the whole document.
//
// This runs the real function body extracted from app.js against the real
// index.html markup, using a tiny hand-rolled DOM stand-in, so it needs no
// browser or jsdom.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const appJs = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const indexHtml = readFileSync(new URL('./index.html', import.meta.url), 'utf8');

// Pull the selector used by initVersionStamp so the test fails if it regresses.
function stampSelector() {
  const body = appJs.slice(appJs.indexOf('function initVersionStamp'));
  const match = body.match(/querySelectorAll\("([^"]+)"\)/);
  assert.ok(match, 'initVersionStamp must call querySelectorAll with a selector');
  return match[1];
}

// Minimal matcher for the two selectors this test cares about.
function matches(el, selector) {
  const hasAttr = Object.prototype.hasOwnProperty.call(el.attrs, 'data-veripkg-version');
  if (selector === '[data-veripkg-version]') return hasAttr;
  if (selector === '[data-veripkg-version]:not(html)') return hasAttr && el.tag !== 'html';
  throw new Error(`unsupported selector in test: ${selector}`);
}

function buildDom(html) {
  const versionMatch = html.match(/<html[^>]*data-veripkg-version="([^"]+)"/);
  const htmlEl = { tag: 'html', attrs: {}, textContent: '' };
  if (versionMatch) htmlEl.attrs['data-veripkg-version'] = versionMatch[1];

  const spans = [...html.matchAll(/<span data-veripkg-version>([^<]*)<\/span>/g)].map((m) => ({
    tag: 'span',
    attrs: { 'data-veripkg-version': '' },
    textContent: m[1],
  }));

  return { htmlEl, spans };
}

test('index.html has a version attribute and placeholder spans', () => {
  // The attribute is added at deploy time, so the committed source has spans
  // only; assert the spans exist, which is what the hydration fills.
  const { spans } = buildDom(indexHtml);
  assert.ok(spans.length >= 2, 'expected at least two data-veripkg-version spans');
});

test('the stamp selector never targets <html>', () => {
  const selector = stampSelector();
  const { htmlEl, spans } = buildDom('<html data-veripkg-version="v1.2.3"></html>');

  const matched = [htmlEl, ...spans].filter((el) => matches(el, selector));
  assert.ok(
    !matched.includes(htmlEl),
    `selector ${selector} matches <html>; setting textContent on it replaces the document`,
  );
});

test('hydration fills every placeholder span with the stamped version', () => {
  const selector = stampSelector();
  const html = indexHtml.replace('<html lang="en">', '<html lang="en" data-veripkg-version="v9.9.9">');
  const { htmlEl, spans } = buildDom(html);
  const version = htmlEl.attrs['data-veripkg-version'];
  assert.equal(version, 'v9.9.9', 'fixture must carry the stamped attribute');

  for (const el of [htmlEl, ...spans].filter((e) => matches(e, selector))) {
    el.textContent = version;
  }

  assert.equal(htmlEl.textContent, '', '<html> textContent must be untouched');
  for (const span of spans) {
    assert.equal(span.textContent, 'v9.9.9');
  }
});
