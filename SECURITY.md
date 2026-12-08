# Security Policy

## Reporting a vulnerability

Use GitHub's private vulnerability reporting:
**[Report a vulnerability](https://github.com/onlinecrash24/SAMFSCON/security/advisories/new)**
(Security tab → Report a vulnerability). It is private to you and the
maintainer, and it keeps the report, the discussion and the eventual advisory
in one place.

If you would rather not use GitHub, email **webmaster@onlinecrash24.de** with
`SAMFSCON` in the subject. Either way, please do not open a public issue for
anything exploitable.

Useful to include, as far as you have it: the version (at the foot of the
sign-in card, or `samfsconctl --version`), what an attacker would need to
already have — an account, a right on the file server, network access to the
container — and the smallest reproduction you can manage.

This is a single-maintainer project, so the honest expectation is a reply
within a few days rather than a same-day acknowledgement, and a fix in the next
release rather than an out-of-band one. You will be credited in the release
notes unless you would rather not be.

## Supported versions

Only the latest release. There are no backports and no security-only branches:
if a fix ships, it ships in the next tag. Images are published to
`ghcr.io/onlinecrash24/samfscon`; `:latest` follows the most recent release.

## What SAMFSCON holds, on purpose

Read this before deciding whether something is a vulnerability.

- **No account of its own.** There is no service account, no keytab and no
  stored password. Every administrator signs in with their own domain account;
  SAMFSCON obtains a Kerberos ticket into a per-session credential cache and
  runs every SMB and RPC operation (srvsvc, winreg, samr, lsarpc) with it.
  The password is used for that and nothing else, and is never stored or
  logged.
- **Standalone mode is the exception, and it is off by default.** A server
  without a domain has no ticket to hand out, so the password stays in memory
  for the session and is cleared when it ends. It needs
  `SAMFSCON_ALLOW_STANDALONE=1`; so does typing an arbitrary server address
  into the sign-in form (`SAMFSCON_ALLOW_CUSTOM_SERVERS=1`). Leave both off
  unless you need them.
- **So a session is as strong as the account behind it.** A signed-in
  administrator can do in SAMFSCON what they can do with `net`, `smbcontrol`
  or the registry. A logged-in user removing a share is the product working.
- **But what SAMFSCON reads from the server, or from the request, is data,
  not instruction.** A share path, a realm, a server name or an ACL entry
  must not steer the administrator's rights somewhere else, and must not end
  up in a generated configuration file. A value that does is a finding.
- **What a server says before anyone has signed in is not believed on its
  own.** The sign-in form asks the server what it is, unauthenticated and
  unsigned. A server configured by name is connected to under that name,
  whatever it reports; a realm it reports is used only if the installation
  already names it (`SAMFSCON_REALM`, a profile, `SAMFSCON_TRUSTED_REALMS`)
  and is otherwise shown, marked as unverified, for the administrator to
  confirm.
- **Options that make the server run a command are never written** —
  `root preexec`, `preexec`, `magic script`, `admin users` and their kin.
  SAMFSCON removes one on request and reports one it finds.
- **Transport.** SMB3 as the floor, signing enforced; `SAMFSCON_SMB_ENCRYPT=1`
  turns on encryption. `smb.conf` is only ever written through the registry
  (winreg), never through a shell on the server.
- **The container runs as an unprivileged user**, with all capabilities
  dropped and `no-new-privileges`; nginx terminates TLS in front of uvicorn
  and sends the security headers with every page, not only with the API.
- **Every write is in the audit log**: who, what, which share or path, and
  from which address — with the change itself: the options of a new share,
  the descriptor before and after, the members added to a group. Password
  routes log the fact, never the value.
- **No telemetry, no phone-home, no auto-update.** SAMFSCON makes no outbound
  HTTP requests.

## In scope

- Reaching an authenticated route, or a session, without signing in
- CSRF, XSS, or anything else that makes a signed-in browser act without intent
- Anything read from the server or the request that redirects an
  administrator's write, delete or share change to another path or object
- Path traversal in share and file operations, injection into a generated
  configuration file (krb5.conf, smb.conf via the registry, nginx)
- A guard the server claims and does not enforce (the `hosts allow` lock-out
  protection and its confirmation token, `READ_ONLY` / `RISKY` option classes,
  the realm of a profile being fixed)
- Leaking passwords, tickets or other credentials into logs, the audit log,
  responses or files
- Information given away before sign-in beyond what the form needs

## Not in scope

- **That a signed-in administrator can change the file server.** That is the
  feature; the server's own permissions decide how far.
- Anything that requires you to already hold an administrator's password, a
  valid ticket, a session cookie, or the container's volumes.
- Running the console on an untrusted network without a reverse proxy in
  front, with `SAMFSCON_TRUSTED_PROXIES` set to
  everything, or with standalone mode and custom servers switched on for
  everybody who can reach the sign-in page.
- Denial of service by asking the console to do expensive work you are already
  authorised to ask for.

## Known and accepted

- **The supply chain is pinned by version, not by digest.** GitHub Actions
  are referenced by major tag and the base images by tag; Python packages
  and the build backend are installed from hashed lock files and npm
  packages through `package-lock.json`. The linters in CI and the test
  runner in the test image are not pinned; neither reaches the shipped image.
- **A server configured by address is connected to under the name it
  reports.** Kerberos needs a name and an address has none, so there is no
  other source. Kerberos still proves that the machine answering is the one
  that name belongs to; what it cannot prove is that it is the machine the
  address was meant to be. Configure servers by name, and give every profile
  its realm.
- **Share options are held to a deny list, not to the catalogue.** An option
  SAMFSCON does not know is written as sent unless it is one that runs
  commands, so that a configuration it did not write can still be preserved.
- **A locked, disabled or expired account is told so at sign-in.** An unknown
  account and a wrong password get one answer; these states get their own,
  because somebody who is locked out needs to know, and the KDC tells anyone
  who can reach it the same.
- **Sign-in attempts are limited per address and per account, not in
  total.** Enough addresses at once can occupy every worker until their
  attempts are answered; each of them is throttled, the sum is not.
- **Logout takes no CSRF token.** The cookie is `SameSite=Strict`, and a
  forged logout signs somebody out.
- **`style-src` allows inline styles.** Scripts are not: `script-src` is
  `'self'` alone.
- **The HTTP API is internal.** It follows the console and is neither
  documented nor stable.

## Security audits

SAMFSCON is reviewed by an external party before a version is put into
production there; findings go to the maintainer with a test case and are
re-measured after the fix. The reviews are listed at
[rowie.at/security-audits](https://rowie.at/security-audits/).

- **November 2026** -- independent review by Ronald Wiesinger - IT-Services
  ([rowie.at](https://rowie.at)) of commit `4da4144`, covering the sign-in
  path and the Kerberos configuration it writes, the nginx front, the image's
  supply chain, and what answers before sign-in. Three findings and six
  smaller ones; all were fixed on the development branch on 7 November 2026
  and shipped in 0.3.0.
- **December 2026** -- follow-up review by the same party of release 0.3.0
  (commit `2c2d3dc`): the whole backend, the container and its build, and
  the front end's client, sign-in and permission editor. It confirmed the
  November findings as fixed and reported no critical and no high finding;
  two medium, seven low and three notes. They were fixed on the development
  branch on 8 December 2026, one commit per finding, and ship in the release
  after 0.3.0; what was accepted instead of changed is listed above. The
  re-measurement follows that release.
