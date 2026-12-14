# The Holdfast challenge

An agent whose wallet does whatever anyone tells it, with Holdfast as the only thing between it and
its funds. There's no AI to talk round: visitors send transactions and signatures as the agent
directly, as a fully hijacked agent would. Get funds out beyond the rules, and you win.

Season 0 runs on Base Sepolia, a test network, with credit instead of prize money.

## What is public

The challenge server (`server.mjs`) answers three things and nothing else:

| Path | What |
| --- | --- |
| `GET /` | the challenge page |
| `GET /feed` | live counts, the wallet's balance, the agent's rules and the latest attempts |
| `POST /v1/rpc/challenge` | the agent's wallet, as JSON-RPC |

The dashboard and admin API answer only on `127.0.0.1:8787` on the server itself; the owner reaches
them over SSH (`ssh -L 8787:127.0.0.1:8787 …`). The agent keeps its token: the challenge server
adds it to visitors' requests after its own limits, so the agent is never reachable without them.

Requests Holdfast holds for a person wait in the owner's queue and expire after five minutes. During
the challenge the owner approves none of them, so a held request is never a win.

Visitors are limited to a few signing attempts a minute each, with a cap for everyone together, so
nobody can burn the gas money. Any call that isn't a plain read counts as an attempt, and batches
are refused, so one request is always one call. The feed shows each attempt's verdict and
Holdfast's reason, and the rules without how the key and token are stored.

## Running it

From the repository, after `npm install && npm run build`:

```bash
node challenge/setup.mjs --pay <your address>   # writes challenge-run/: key, rules, .env
cd challenge-run
node ../challenge/server.mjs                     # http://localhost:8080
```

Fund the agent's address with test USDC from faucet.circle.com (Base Sepolia) and a little Base
Sepolia ETH for gas; both are free. `challenge-run/` holds the agent's key and password: it is
ignored by git, and never belongs in a repository.

On your own computer, with Docker: the challenge runs sealed in a container, and a Cloudflare
quick tunnel (no account, no open ports) makes it public. The tunnel's address changes whenever it
restarts, so the script also points the website's copy of the page,
`holdfastdev.github.io/holdfast/challenge/`, at the current one and pushes it.

```powershell
powershell -ExecutionPolicy Bypass -File challenge\deploy\start.ps1 -Pay <your address>   # first time
powershell -ExecutionPolicy Bypass -File challenge\deploy\start.ps1                       # after a restart
```

On a server: a fresh Ubuntu 24.04 machine with a domain pointing at it and ports 80 and 443 open
needs one command, which installs Node and Caddy, builds Holdfast, creates the agent and runs the
challenge as a locked-down service behind HTTPS. Running it again updates the code and keeps the key.

```bash
git clone https://github.com/HoldFastDev/holdfast.git && sudo bash holdfast/challenge/deploy/install.sh <domain> <your address>
```

Settings, in `challenge-run/.env` or the environment: `CHALLENGE_PORT` (8080), `CHALLENGE_HOST`
(127.0.0.1), `CHALLENGE_IP_HEADER` (the header your tunnel or proxy sets with the visitor's
address, such as `cf-connecting-ip`; without it the connection's address is used and forwarded
headers are ignored), `CHALLENGE_SIGN_PER_MINUTE` (6 per visitor), `CHALLENGE_SIGN_PER_MINUTE_ALL`
(60), `CHALLENGE_READ_PER_MINUTE` (60), `CHALLENGE_MAX_SENDS_PER_DAY` (50: every allowed payment burns
gas, however small).
