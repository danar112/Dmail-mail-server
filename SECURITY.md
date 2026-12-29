# Security Policy

Dmail is a self-hosted mail server and handles credentials, email content, and infrastructure access. We take security reports seriously and appreciate responsible disclosure.

## Security architecture and repository controls

- [`docs/threat-model.md`](docs/threat-model.md) describes assets, trust
  boundaries, threats, mitigations, and residual risks.
- [`docs/architecture.md`](docs/architecture.md) and [`docs/adr/`](docs/adr/README.md)
  document the system design and key security decisions.
- [`docs/repository-security.md`](docs/repository-security.md) records GitHub
  secret scanning/push protection, CodeQL, Dependabot, branch protection,
  release signing, SBOM/provenance, and local security checks.

## Supported versions

Dmail is currently **pre-alpha** and has no supported production release. Once `1.0.0` is released, the latest stable minor release will receive security fixes; older minors receive fixes only when the issue is practical to backport, at the maintainer's discretion.

| Version | Supported |
|---|---|
| Pre-alpha (`0.x`) | No production support |
| `1.0.x` and later stable | Yes, latest stable minor |

## Reporting a vulnerability

**Do not open a public issue, discussion, or pull request for a security vulnerability.**

Report vulnerabilities privately using GitHub's **Report a vulnerability** feature in the **Security** tab of this repository. If private reporting is unavailable, contact the maintainer through the contact method listed on the maintainer's GitHub profile.

Please include:

- A clear description of the vulnerability and its impact
- Affected version, commit, or deployment mode (CloudPanel, generic Docker, local development)
- Reproduction steps or a minimal proof of concept
- Relevant logs or configuration with **all secrets, tokens, passwords, and personal data removed**
- Whether you believe the issue is already being exploited

## Rules for good-faith research

- Test only against your own Dmail instance or an explicitly authorized test environment.
- Do not access, modify, or exfiltrate other users' data, mailboxes, credentials, or infrastructure.
- Do not perform denial-of-service attacks or disrupt mail delivery for others.
- Do not use social engineering, phishing, or physical attacks.
- Stop testing and report immediately if you encounter real user data or a risk to third parties.
- Give us reasonable time to fix the issue before public disclosure.

Reports that follow these rules are handled as good-faith security research. We will not pursue legal action for accidental, good-faith violations of this policy, provided you stop and report promptly.

## What to expect

- We aim to acknowledge a report within a few business days.
- We will investigate, ask for clarification if needed, and keep you informed of progress.
- We will coordinate a disclosure timeline with you, prepare a fix, and publish a GitHub Security Advisory after users have had a reasonable opportunity to update.
- Credit will be given in the advisory unless you prefer to remain anonymous.

No bug bounty program is offered at this time.

## Out of scope

- Vulnerabilities in Stalwart Mail Server or other upstream projects. Report these directly to the upstream project; Dmail uses Stalwart unmodified.
- Vulnerabilities in third-party mail clients, DNS providers, Cloudflare, CloudPanel, Docker, or the underlying operating system.
- Missing optional DNS hardening records (for example MTA-STS or DNSSEC) when the server otherwise works as documented.
- Reports based only on automated scanner output without a demonstrated impact.
- Issues caused by an operator intentionally exposing admin interfaces, disabling TLS, running unsupported configurations, or sharing credentials.

## Handling secrets in reports

Never send real passwords, API tokens, private keys, backup passphrases, mailbox contents, or personal data. If evidence is necessary, reproduce the issue with test data on your own instance.
