/**
 * Creates the dashboard admin token.
 *
 *   npm run admin:token            new token; writes its SHA-256 to .env (ADMIN_TOKEN_SHA256)
 *   npm run admin:token -- --rotate  replace an existing one (the old token stops working on restart)
 *   npm run admin:token -- --viewer  a read-only token for someone who should watch, not act
 *
 * Only the hash is stored. The token itself is printed once: keep it in a password manager.
 */
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const ENV_FILE = '.env';
const rotate = process.argv.includes('--rotate');
// --viewer: a read-only token (sees the dashboard, can't approve, freeze or edit rules).
const viewer = process.argv.includes('--viewer');
const VAR = viewer ? 'VIEWER_TOKEN_SHA256' : 'ADMIN_TOKEN_SHA256';

const token = randomBytes(32).toString('base64url');
const hash = createHash('sha256').update(token, 'utf8').digest('hex');
const line = `${VAR}=${hash}`;

let wrote = false;
if (existsSync(ENV_FILE)) {
  const env = readFileSync(ENV_FILE, 'utf8');
  const existing = new RegExp(`^${VAR}=.*$`, 'm');
  if (existing.test(env)) {
    if (!rotate) {
      console.error(`✗ .env already has ${VAR}. Run with --rotate to replace it.`);
      process.exit(1);
    }
    writeFileSync(ENV_FILE, env.replace(existing, line));
  } else {
    writeFileSync(ENV_FILE, `${env}${env.endsWith('\n') || env.length === 0 ? '' : '\n'}\n# Dashboard ${viewer ? 'read-only' : 'admin'} token (hash only; see npm run admin:token)\n${line}\n`);
  }
  wrote = true;
}

console.log(`\nYour dashboard ${viewer ? 'read-only' : 'admin'} token (shown once, save it in a password manager):\n`);
console.log(`  ${token}\n`);
if (wrote) console.log(`✓ Saved its hash to ${ENV_FILE}. Restart the firewall, then open http://localhost:8787/dashboard`);
else console.log(`No ${ENV_FILE} found. Add this line to your environment:\n  ${line}`);
