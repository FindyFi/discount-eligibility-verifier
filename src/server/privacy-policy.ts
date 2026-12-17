/**
 * Startup check of the operator's privacy policy. It can tell that a policy is missing or unfinished, not that it is right.
 */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { ServiceConfig } from './config.js';

const LOCAL_HOST = /^(localhost|.+\.localhost|127(\.\d+){3}|\[::1\])$/;
const EXAMPLE_HOST = /(^|\.)(example|example\.(com|net|org))$/;
const TEMPLATE_HINT = 'see "Privacy policy" in the README';

/**
 * Warnings about the configured policy links; empty when all is well or the service runs on localhost.
 * Policies hosted elsewhere are not fetched: another site's outage would only cause false warnings.
 */
export async function privacyPolicyWarnings(config: Pick<ServiceConfig, 'publicUrl' | 'policyUri' | 'federation'>, staticDir: string): Promise<string[]> {
  const base = new URL(config.publicUrl);
  if (LOCAL_HOST.test(base.hostname)) return [];
  const uris = [...new Set([config.policyUri, config.federation?.policyUri].filter((u) => u !== undefined))];
  if (uris.length === 0) return [`No policyUri configured: users are not told how their data is processed (${TEMPLATE_HINT})`];
  const warnings = await Promise.all(uris.map((uri) => checkPolicy(uri, base, staticDir)));
  return warnings.filter((w) => w !== undefined);
}

async function checkPolicy(uri: string, base: URL, staticDir: string): Promise<string | undefined> {
  const url = URL.canParse(uri) ? new URL(uri) : undefined;
  if (url?.protocol !== 'https:') return `policyUri ${uri} is not an https URL`;
  if (EXAMPLE_HOST.test(url.hostname)) return `policyUri ${uri} is an example address: set it to your own privacy policy (${TEMPLATE_HINT})`;

  const basePath = base.pathname.replace(/\/*$/, '/');
  if (url.host !== base.host || !url.pathname.startsWith(basePath)) return undefined;
  let file: string;
  let html: string;
  try {
    // URL parsing has resolved any dot segments; an encoded slash could still hide some.
    const path = decodeURIComponent(url.pathname.slice(basePath.length));
    if (path.split(/[/\\]/).includes('..')) return `policyUri ${uri} is not a page of this service`;
    file = join(staticDir, path === '' || path.endsWith('/') ? `${path}index.html` : path);
    html = await readFile(file, 'utf8');
  } catch {
    return `policyUri ${uri} points to this service, but there is no such page in ${staticDir}/ (${TEMPLATE_HINT})`;
  }
  if (/\[\[[^\]]*\]\]/.test(html)) return `The privacy policy ${file} still has [[...]] placeholders from the template`;
  return undefined;
}
