# Security policy

Holdfast sits in front of wallets that hold real money, so we treat security reports as
the highest priority.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository.
Do not open a public issue for anything that could be used to move funds, bypass a policy,
approve a request without the owner, or read another agent's data.

Include what you found, how to reproduce it (a failing test is ideal: see `test/redTeam.test.ts`
for the style), and the impact you believe it has. We aim to acknowledge reports within two
business days and to ship a fix or mitigation for critical issues within seven days.

## In scope

- Any way to get a transaction or signature out of the firewall that its policy should refuse,
  or that the owner did not approve
- Any way for an agent to use or learn a firewall-held key, or to sign around the firewall
- Any way to resolve an approval or unfreeze an agent without the owner's Telegram account or the
  admin token
- Spend-limit bypasses (races, restarts, double counting in the agent's favour)
- Injection into the dashboard or the Telegram card

## Out of scope

- A compromised host running the firewall (whoever controls the host controls the keys; see the
  deployment requirements in AUDIT.md)
- Contracts the owner chose to allow-list behaving maliciously
- Denial of service that requires the agent's own credentials

The full threat model, findings and residual risks are in [AUDIT.md](AUDIT.md).
