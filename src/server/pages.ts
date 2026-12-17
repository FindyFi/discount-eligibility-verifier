import { createHash } from 'node:crypto';
import type { Context, MiddlewareHandler } from 'hono';

/** Placeholder in the static HTML pages for the public base URL (link previews need absolute og:url and og:image). */
export const PUBLIC_URL_PLACEHOLDER = '%PUBLIC_URL%';
/** Placeholder for the footer link to the operator's privacy policy; left out when none is configured. */
export const PRIVACY_POLICY_LINK_PLACEHOLDER = '%PRIVACY_POLICY_LINK%';
/** Placeholder for the policy's address in an attribute (kiosk page); empty when none is configured. */
export const PRIVACY_POLICY_URI_PLACEHOLDER = '%PRIVACY_POLICY_URI%';

/** Fills the placeholders in HTML responses from the configuration. Other responses pass through untouched. */
export function fillPlaceholders(publicUrl: string, policyUri?: string): MiddlewareHandler {
  const policyHref = escapeAttribute(policyUri ?? '');
  const policyLink = policyHref ? `<a href="${policyHref}">Privacy policy</a>` : '';
  return async (c, next) => {
    await next();
    if (!c.res.ok || !c.res.headers.get('content-type')?.startsWith('text/html')) return;
    const original = c.res;
    if (c.req.method === 'HEAD') {
      // No body to fill in, so the file's length and date don't describe the page.
      const headers = new Headers(original.headers);
      headers.delete('content-length');
      headers.delete('last-modified');
      replaceResponse(c, new Response(null, { status: original.status, headers }));
      return;
    }
    const html = (await original.text())
      .replaceAll(PUBLIC_URL_PLACEHOLDER, publicUrl)
      .replaceAll(PRIVACY_POLICY_LINK_PLACEHOLDER, () => policyLink)
      .replaceAll(PRIVACY_POLICY_URI_PLACEHOLDER, () => policyHref);
    const headers = new Headers(original.headers);
    headers.set('content-length', String(Buffer.byteLength(html)));
    // The page is no longer the file on disk, so the file's date says nothing about it (cacheStatic sets an ETag).
    headers.delete('last-modified');
    replaceResponse(c, new Response(html, { status: original.status, headers }));
  };
}

const escapeAttribute = (s: string) => s.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;');

/** Cache-Control for static files by extension. Pages, scripts and styles change with deployments and keep their names. */
export function staticCacheControl(path: string): string {
  if (/\.(woff2?|ttf|otf)$/i.test(path)) return 'public, max-age=604800';
  if (/\.(png|jpe?g|gif|svg|webp|ico)$/i.test(path)) return 'public, max-age=86400';
  return 'no-cache';
}

/**
 * Cache headers for static files: Cache-Control by type and a strong ETag of the bytes actually sent, answering
 * If-None-Match with 304. Without them, browsers cache by a guess from Last-Modified and keep stale pages for days.
 */
export function cacheStatic(): MiddlewareHandler {
  return async (c, next) => {
    await next();
    if (c.res.status !== 200 || !['GET', 'HEAD'].includes(c.req.method)) return;
    const original = c.res;
    if (c.req.method === 'HEAD') {
      // serveStatic sends HEAD without a body, so there is nothing to compute an ETag from.
      const headers = new Headers(original.headers);
      headers.set('cache-control', staticCacheControl(c.req.path));
      headers.delete('last-modified');
      replaceResponse(c, new Response(null, { status: 200, headers }));
      return;
    }
    const body = Buffer.from(await original.arrayBuffer());
    const etag = `"${createHash('sha256').update(body).digest('base64url').slice(0, 27)}"`;
    const headers = new Headers(original.headers);
    headers.set('cache-control', staticCacheControl(c.req.path));
    headers.set('etag', etag);
    headers.delete('last-modified');
    const ifNoneMatch = c.req.header('if-none-match');
    if (ifNoneMatch && ifNoneMatch.split(',').some((t) => t.trim().replace(/^W\//, '') === etag || t.trim() === '*')) {
      headers.delete('content-length');
      headers.delete('content-type');
      replaceResponse(c, new Response(null, { status: 304, headers }));
      return;
    }
    headers.set('content-length', String(body.length));
    replaceResponse(c, new Response(body, { status: 200, headers }));
  };
}

/** Responses of the API and session endpoints carry personal data and single-use values: never store them. */
export function noStore(): MiddlewareHandler {
  return async (c, next) => {
    await next();
    c.res.headers.set('cache-control', 'no-store');
  };
}

/**
 * Assigning c.res copies the previous response's headers onto the new one, Content-Length included, and Node would
 * then cut a longer body short. Clearing it first keeps only the new response's headers.
 */
function replaceResponse(c: Context, res: Response) {
  c.res = undefined;
  c.res = res;
}
