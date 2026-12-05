/**
 * Downloads a public scam-address list for DENYLIST_PATH.
 *
 *   npm run threats:update                  ScamSniffer's phishing-address list → data/denylist.json
 *   npm run threats:update -- <url> [file]  any list with 0x addresses in it
 *
 * ScamSniffer publishes its list under GPL-3.0 with a 7-day delay; Holdfast only reads it at
 * runtime and does not ship it. Run this on a schedule (daily is plenty) and restart Holdfast.
 * A download that looks wrong (too small, no addresses) never replaces a working list.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const DEFAULT_URL = 'https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json';
const url = process.argv[2] ?? DEFAULT_URL;
const out = process.argv[3] ?? 'data/denylist.json';
const ADDRESS_RE = /0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g;

const res = await fetch(url, { signal: AbortSignal.timeout(30_000) });
if (!res.ok) {
  console.error(`Download failed: HTTP ${res.status} from ${url}`);
  process.exit(1);
}
const text = await res.text();
const found = new Set((text.match(ADDRESS_RE) ?? []).map((a) => a.toLowerCase()));
const previous = existsSync(out) ? new Set((readFileSync(out, 'utf8').match(ADDRESS_RE) ?? []).map((a) => a.toLowerCase())) : new Set<string>();

// A feed that suddenly shrinks by more than half is more likely broken than cleaned up.
if (found.size === 0 || (previous.size > 0 && found.size < previous.size / 2)) {
  console.error(`Refusing to replace ${out}: the download has ${found.size} addresses (current list: ${previous.size}).`);
  process.exit(1);
}

mkdirSync(dirname(out), { recursive: true });
const tmp = `${out}.tmp`;
writeFileSync(tmp, `${JSON.stringify([...found].sort(), null, 0)}\n`);
renameSync(tmp, out);
console.log(`Saved ${found.size} scam addresses to ${out} (was ${previous.size}).`);
console.log(`Set DENYLIST_PATH=${out} in .env and restart Holdfast to use it.`);
