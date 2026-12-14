# Running Holdfast in production

## 1. On your own machine (with the dashboard)

```bash
npx -y @holdfastdev/holdfast init     # key, rules, dashboard token; secrets kept out of git
npx -y @holdfastdev/holdfast start
```

Open **http://127.0.0.1:8787/dashboard** and paste the dashboard token `init` printed. Keep it in a
password manager: only its SHA-256 is stored, so it can't be recovered. Lost it? Run
`npx -y @holdfastdev/holdfast token` in the same folder for a new one, then restart.

State lives in SQLite (built into Node 22.13+), in `data/holdfast.db`. It holds each agent's rolling
24-hour spend, which agents are frozen, the audit trail and approval history. All of it survives a
restart:

- A frozen agent **stays frozen** after a restart. Unfreeze it from the dashboard or with
  `/unfreeze <agent>` in Telegram.
- Daily limits **don't reset** when the firewall restarts.
- A request still waiting for approval when the firewall stops is recorded as **expired**. Nothing
  is ever sent from history; the agent has to ask again.

## 2. On a server (Docker)

```bash
mkdir -p config keys data
cp config/policies.example.json config/policies.json   # edit for your agents
npm run keys:new -- keys/my-agent.json                 # firewall-held key (optional, recommended)
npm run admin:token                                    # writes ADMIN_TOKEN_SHA256 to .env
docker compose up -d --build
```

The container runs as a non-root user with a read-only filesystem; only `./data` is writable. It
listens on `127.0.0.1:8787`. To reach it remotely, put HTTPS in front:

```caddyfile
firewall.example.com {
  reverse_proxy 127.0.0.1:8787
}
```

and set `TRUST_PROXY=true` in `.env`, so login throttling sees real client addresses. Every agent
needs a token then (`holdfast token`, or `authTokenSha256` in its policy): Holdfast refuses to start
while an agent without one is reachable from the network, unless `ALLOW_AGENTS_WITHOUT_TOKEN=true`.

Health checks:

| Endpoint | Meaning |
| --- | --- |
| `GET /healthz` | Process is up (Docker `HEALTHCHECK` uses it) |
| `GET /readyz` | Database answers and the upstream node is reachable (503 otherwise) |

## 3. Production checklist

- [ ] **The agent can only reach the firewall.** Block its outbound traffic to anything else (no public
      RPCs). With a firewall-held key the agent has nothing to sign with anyway.
- [ ] **Keys:** keystore files in `keys/`, password in `SIGNER_KEYSTORE_PASSWORD` from your secret
      manager, never `privateKeyEnv`.
- [ ] **The firewall runs on a different host or container from the agent.** Whoever controls the
      firewall host controls the keys.
- [ ] **Dashboard only over HTTPS**, token in a password manager.
- [ ] **Telegram** set up (`TELEGRAM_BOT_TOKEN`, `OWNER_TELEGRAM_ID`), so approvals reach your phone.
- [ ] **Back up `data/firewall.db`** (e.g. `sqlite3 data/firewall.db ".backup backup.db"` nightly).
- [ ] **One instance per database.** Spend limits are enforced atomically inside one SQLite file;
      several instances need a shared store (planned).
- [ ] Per-agent `authTokenSha256` set, so only your agent can use its endpoint.
