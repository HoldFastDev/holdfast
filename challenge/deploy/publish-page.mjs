/**
 * Writes the challenge page into the website (site/challenge/index.html), pointed at the server's
 * current public address, so the page keeps one fixed link while the address behind it changes.
 *
 *   node challenge/deploy/publish-page.mjs https://<name>.trycloudflare.com
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const api = process.argv[2] ?? '';
if (!/^https:\/\/[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(api)) {
  console.error('Usage: node challenge/deploy/publish-page.mjs https://<host>');
  process.exit(2);
}

const page = readFileSync(new URL('../page.html', import.meta.url), 'utf8');
const csp = [
  "default-src 'none'",
  "script-src 'unsafe-inline'",
  "style-src 'unsafe-inline'",
  `connect-src ${api}`,
  'img-src data:',
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');
const head = `<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="challenge-api" content="${api}">`;
if (!page.includes('<meta charset="utf-8">')) throw new Error('page.html has no charset tag to anchor on');

const out = new URL('../../site/challenge/index.html', import.meta.url);
mkdirSync(new URL('.', out), { recursive: true });
writeFileSync(out, page.replace('<meta charset="utf-8">', head));
console.log(`site/challenge/index.html now points at ${api}`);
