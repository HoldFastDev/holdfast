/**
 * `holdfast token`: a new dashboard token for the setup in this folder.
 *
 *   holdfast token            replaces the admin token (the old one stops working on restart)
 *   holdfast token --viewer   a read-only token, for someone who should watch but not act
 *
 * Only the SHA-256 goes into .env; the token is printed once.
 */
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

/** Returns .env with `name` set to `value`, replacing an existing line or adding one. */
export function setEnvLine(env: string, name: string, value: string, comment: string): string {
  const line = `${name}=${value}`;
  const existing = new RegExp(`^${name}=.*$`, 'm');
  if (existing.test(env)) return env.replace(existing, line);
  const lead = env.length === 0 || env.endsWith('\n') ? '' : '\n';
  return `${env}${lead}\n# ${comment}\n${line}\n`;
}

export function main(args: string[]): void {
  const viewer = args.includes('--viewer');
  if (args.some((a) => a !== '--viewer')) {
    process.stderr.write('Usage: holdfast token [--viewer]\n');
    process.exit(2);
  }
  if (!existsSync('.env')) {
    process.stderr.write('There is no .env in this folder. Run it where you ran holdfast init.\n');
    process.exit(1);
  }
  const token = randomBytes(32).toString('base64url');
  const hash = createHash('sha256').update(token, 'utf8').digest('hex');
  const name = viewer ? 'VIEWER_TOKEN_SHA256' : 'ADMIN_TOKEN_SHA256';
  const label = viewer ? 'Read-only dashboard token' : 'Dashboard admin token';
  writeFileSync('.env', setEnvLine(readFileSync('.env', 'utf8'), name, hash, `${label} (only its SHA-256; see holdfast token)`));
  process.stdout.write(
    `\nNew ${viewer ? 'read-only ' : ''}dashboard token (shown once, keep it in a password manager):\n\n  ${token}\n\n` +
      `Restart Holdfast for it to take effect${viewer ? '' : '; the old token stops working then'}.\n`,
  );
}
