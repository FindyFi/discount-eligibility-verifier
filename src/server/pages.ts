import type { MiddlewareHandler } from 'hono';

/** Placeholder in the static HTML pages for the public base URL (link previews need absolute og:url and og:image). */
export const PUBLIC_URL_PLACEHOLDER = '%PUBLIC_URL%';

/** Fills %PUBLIC_URL% in HTML responses with the configured public URL. Other responses pass through untouched. */
export function fillPublicUrl(publicUrl: string): MiddlewareHandler {
  return async (c, next) => {
    await next();
    if (!c.res.ok || !c.res.headers.get('content-type')?.startsWith('text/html')) return;
    const original = c.res;
    const html = (await original.text()).replaceAll(PUBLIC_URL_PLACEHOLDER, publicUrl);
    const headers = new Headers(original.headers);
    headers.set('content-length', String(Buffer.byteLength(html)));
    // Assigning c.res copies the previous response's headers onto the new one, Content-Length included, and Node
    // would then cut the longer page short. Clearing it first keeps only the headers given here.
    c.res = undefined;
    c.res = new Response(html, { status: original.status, headers });
  };
}
