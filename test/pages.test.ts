import { readFile } from 'node:fs/promises';
import { serveStatic } from '@hono/node-server/serve-static';
import { Hono } from 'hono';
import { describe, expect, it } from 'vitest';
import { cacheStatic, fillPublicUrl } from '../src/server/pages.js';

const publicUrl = 'https://verifier.example.com';
const app = new Hono().use('/*', cacheStatic(), fillPublicUrl(publicUrl), serveStatic({ root: 'public' }));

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
      const other = new Hono().use('/*', cacheStatic(), fillPublicUrl('https://elsewhere.example'), serveStatic({ root: 'public' }));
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

  it('serves the preview image unchanged', async () => {
    const res = await app.request('/og-image.png');
    expect(res.headers.get('content-type')).toBe('image/png');
    expect(Buffer.from(await res.arrayBuffer()).equals(await readFile('public/og-image.png'))).toBe(true);
  });
});
