import { readFile } from 'node:fs/promises';
import { serveStatic } from '@hono/node-server/serve-static';
import { Hono } from 'hono';
import { describe, expect, it } from 'vitest';
import { cacheStatic, fillPlaceholders } from '../src/server/pages.js';

const publicUrl = 'https://verifier.example.com';
const app = new Hono().use('/*', cacheStatic(), fillPlaceholders(publicUrl), serveStatic({ root: 'public' }));

describe('site pages', () => {
  for (const [path, url] of [['/', `${publicUrl}/`], ['/integration.html', `${publicUrl}/integration.html`], ['/kiosk.html', `${publicUrl}/kiosk.html`]] as const) {
    it(`${path} has link preview metadata with absolute URLs`, async () => {
      const res = await app.request(path);
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).not.toContain('%PUBLIC_URL%');
      expect(html).toContain(`<meta property="og:url" content="${url}">`);
      expect(html).toContain(`<meta property="og:image" content="${publicUrl}/og-image.png">`);
      expect(html).toMatch(/<meta property="og:title" content="[^"]+">/);
      expect(html).toMatch(/<meta property="og:description" content="[^"]+">/);
      expect(html).toContain('<meta name="twitter:card" content="summary_large_image">');
      expect(html.trimEnd()).toMatch(/<\/html>$/);
      // The placeholder is shorter than the URL: a stale Content-Length would cut the page short in Node.
      const length = res.headers.get('content-length');
      if (length !== null) expect(Number(length)).toBe(Buffer.byteLength(html));
    });
  }

  describe('privacy policy link', () => {
    const withPolicy = (uri?: string) => new Hono().use('/*', cacheStatic(), fillPlaceholders(publicUrl, uri), serveStatic({ root: 'public' }));
    for (const path of ['/', '/integration.html']) {
      it(`${path} links to the configured policy, and to none without one`, async () => {
        const linked = await (await withPolicy('https://example.com/privacy?a=1&b="$&').request(path)).text();
        expect(linked).toContain('<a href="https://example.com/privacy?a=1&amp;b=&quot;$&amp;">Privacy policy</a>');
        const unlinked = await (await withPolicy().request(path)).text();
        expect(unlinked).not.toContain('Privacy policy');
        expect(unlinked).not.toContain('%PRIVACY_POLICY_LINK%');
      });
    }

    it('gives the kiosk page the address of the policy, or an empty one', async () => {
      expect(await (await withPolicy('https://example.com/privacy?a=1&b=2').request('/kiosk.html')).text()).toContain('data-uri="https://example.com/privacy?a=1&amp;b=2"');
      expect(await (await withPolicy().request('/kiosk.html')).text()).toContain('data-uri=""');
    });

    it('the template names no controller of its own', async () => {
      const template = await readFile('config/privacy.example.html', 'utf8');
      expect(template).toContain('[[CONTROLLER]]');
      expect(template).not.toMatch(/findynet|todiste\.fi/i);
    });
  });

  describe('cache headers', () => {
    it('makes browsers revalidate pages and scripts, with an ETag of the filled-in page', async () => {
      for (const path of ['/kiosk.html', '/site.css']) {
        const res = await app.request(path);
        expect(res.headers.get('cache-control')).toBe('no-cache');
        expect(res.headers.get('last-modified')).toBeNull();
        const etag = res.headers.get('etag')!;
        expect(etag).toMatch(/^"[\w-]{27}"$/);
        const again = await app.request(path, { headers: { 'if-none-match': etag } });
        expect(again.status).toBe(304);
        expect(await again.text()).toBe('');
        expect(again.headers.get('etag')).toBe(etag);
        expect(again.headers.get('content-length')).toBeNull();
        expect((await app.request(path, { headers: { 'if-none-match': '"other"' } })).status).toBe(200);
      }
    });

    it('gives a page a different ETag for a different public URL', async () => {
      const other = new Hono().use('/*', cacheStatic(), fillPlaceholders('https://elsewhere.example'), serveStatic({ root: 'public' }));
      const a = (await app.request('/kiosk.html')).headers.get('etag');
      expect((await other.request('/kiosk.html')).headers.get('etag')).not.toBe(a);
    });

    it('answers HEAD without a made-up ETag or length', async () => {
      const res = await app.request('/kiosk.html', { method: 'HEAD' });
      expect(res.status).toBe(200);
      expect(res.headers.get('cache-control')).toBe('no-cache');
      expect(res.headers.get('etag')).toBeNull();
      expect(res.headers.get('content-length')).toBeNull();
    });

    it('lets images be cached for a day', async () => {
      expect((await app.request('/og-image.png')).headers.get('cache-control')).toBe('public, max-age=86400');
    });

    it('leaves errors alone', async () => {
      const res = await app.request('/missing.html');
      expect(res.status).toBe(404);
      expect(res.headers.get('cache-control')).toBeNull();
    });
  });

  it('serves the icons that the pages link to', async () => {
    for (const page of ['/', '/integration.html', '/kiosk.html', '/compat.html']) {
      const html = await (await app.request(page)).text();
      const icons = [...html.matchAll(/<link rel="(?:icon|apple-touch-icon)" href="([^"]+)"/g)].map((m) => m[1]!);
      expect(icons).toEqual(['favicon.svg', 'logo.png', 'apple-touch-icon.png']);
      for (const icon of icons) expect((await app.request(`/${icon}`)).headers.get('content-type')).toMatch(/^image\/(svg\+xml|png)/);
    }
  });

  it('serves the preview image unchanged', async () => {
    const res = await app.request('/og-image.png');
    expect(res.headers.get('content-type')).toBe('image/png');
    expect(Buffer.from(await res.arrayBuffer()).equals(await readFile('public/og-image.png'))).toBe(true);
  });
});
