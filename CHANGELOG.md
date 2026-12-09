# Changelog

Generated from the annotated git tags by `scripts/build_changelog.py` — the
tag is the source, this file is a copy of it. Do not edit it by hand; the next
release overwrites it.

Each entry is the release note as it was written at the time, unedited. Where
one says something was not verified, that sentence is part of the record and
stays.

Images for every version are on GHCR: `ghcr.io/onlinecrash24/samfscon:0.2.0`
pins one exactly, `:0.2` follows the minor series, `:latest` the newest
release.

---

## 0.3.4 — 2026-12-09

One fix, and it is not a security fix: four options this console offered
have never taken effect. If you set a share's `full_audit` options here,
read the second paragraph.

**Module options with an underscore.** Every option's name was written with
its underscores turned into spaces, on the belief that Samba reads
`vfs_objects` as `vfs objects`. It does not. Samba compares option names
without regard to case and white space and nothing else, and a module asks
for its options under its own name. `full_audit:success`, `:failure`,
`:facility` and `:priority` were therefore stored as `full audit:success`
and so on: shown here as set, read by nothing on the server. The same went
for any module option with an underscore typed in by hand, such as
`streams_xattr:prefix`. A name with a colon in it now keeps its underscores.
One of Samba's own options typed with an underscore is still written with
the space, which is the name Samba knows.

**If you set these options with 0.3.3 or earlier.** They did not apply: the
share audited with the module's defaults, not with what was chosen here.
After the upgrade the four options show as unset, which is what they are to
the server, and the old value stands beside them as an unknown option named
`full audit:…`. Set the option again and the misspelt entry is removed with
it; the audit log records the old value as what was there before. Nothing is
moved on its own.

**Security review.** The reviewer read 0.3.3 and found the one remainder of
the last round fixed; no reported point from the three rounds is open.
SECURITY.md lists it.

**Not verified.** Nothing was run against a file server. How Samba compares
names was read in its source (`strwicmp`, `get_parametric_helper`,
`vfs_full_audit.c`, on its master branch), not measured on a running one.

---

## 0.3.3 — 2026-12-08

One fix, from the reviewer's second re-measurement. It found everything in
0.3.2 fixed or accepted as documented, no new fault from that round, and one
remainder. Nothing else changed; there is nothing to read before upgrading.

**R-1.** 0.3.2 refused a `vfs objects` entry given as a path, because Samba
loads such a module from that file. The check stood behind a lookup of the
option's name as it was written. Samba compares option names without regard
to case or white space, and `vfs object` is a synonym: sent as `vfsobjects`,
`vfs  objects` or `vfs object`, the option was unknown to this console,
written as sent with a path in it, and read by the server as `vfs objects`.

Every option is now looked up in the form Samba compares it in, with that
synonym, and written under the catalogue's own spelling. That is wider than
the one check: whatever the catalogue checks about an option's value now
applies to every spelling of its name, where a respaced name used to skip
all of it. The diagnostics find a stored `vfs objects` key the same way.

**Not verified.** Nothing was run against a file server. That Samba reads
these spellings as one option is assumed, not measured — by this fix, and by
the deny list beside it since 0.3.1. Only the one synonym is known to the
lookup; Samba has others, and under those an option's value is still not
checked against the catalogue. None of them is known to matter for more than
that, and the list was not looked up. The reviewer has not yet seen this
release.

---

## 0.3.2 — 2026-12-08

A second security release, one day after the first. The reviewer re-measured
0.3.1 and found seven of its twelve fixes complete, four partial, none
missing, and three new faults that the fixes themselves had introduced. This
release finishes the partial ones and corrects the new ones. Nothing was
added.

**Read this before upgrading.** Three things behave differently.

- The realm field is no longer filled in for you. Where a server has no
  configured realm, the realm it reports is shown beside the empty field with
  a button, and you take it or type one. Give every profile its realm, or
  list the realm in `SAMFSCON_TRUSTED_REALMS`, and the question does not come
  up.
- `user@OTHER.REALM` signs in only if that realm is the server's own or one
  the installation names. An account from a trusted domain needs that domain
  in `SAMFSCON_TRUSTED_REALMS`.
- The limit on sign-in attempts at one account, counted across all addresses,
  is `SAMFSCON_LOGIN_ACCOUNT_MAX_ATTEMPTS` and defaults to 10 per window. It
  was 20, fixed in code. Set it below your domain's lockout threshold.

**Introduced by 0.3.1, corrected here.**

- N-1. The new account-wide sign-in limit was four times the per-address one:
  20 with the shipped settings, so a domain that locks an account at 20
  failed attempts or fewer could be made to lock it through the form from
  four addresses. It is a setting now; see above. It stays a trade, and
  SECURITY.md says which.
- N-2. The new splitting of a permission list counted brackets inside the
  strings of a conditional entry. An opening bracket there made that entry
  and every one after it disappear from the editor, and the next save wrote
  the list back without them. Strings are skipped, and a descriptor whose
  brackets or quotes do not close is refused rather than shown short.
- N-3. The new check on a server address met a configured one as it stood: a
  trailing dot, a port or an umlaut in `SAMFSCON_SERVER_HOST` or in a profile,
  all of which worked in 0.3.0, failed at every use, starting with the server
  list the sign-in form loads. Configured addresses are cleaned as typed ones
  are, when they are loaded; one that is still not a host is logged and left
  out.

**Finished here.**

- F-2. Taking the realm a server names for itself is an act. 0.3.1 typed it
  into the field, and pressing Enter confirmed it.
- F-3. The realm in a user name is held to the installation's list. It was
  checked for its shape only, and chose which KDC the container looked up.
- F-6. Three other routes to a command running on the file server are closed
  as far as a rule about names can close them: an option name may hold no
  control character; `vfs objects` takes module names and no paths; and an
  option whose name contains command, script, exec or program is refused,
  whichever module defines it. The diagnostics report all three.
- F-10. The notes of a successful probe no longer quote the library's error
  text, which the error path had already stopped sending.
- F-12. A client still sending the old name of the inheritance flag is
  refused instead of being answered "saved" with the flag off.

SECURITY.md said more than the code did in three places; it says what is the
case now, and lists what was deliberately left: `force user = root` and a
share path of `/` are reported and not refused, the diagnostics read only a
share's own registry key, the probe tells an unauthenticated caller what a
configured server reports about itself, and the built-in administrator and
guest can be changed though not deleted.

**Not verified.** As with 0.3.1, none of this was run against a file server;
every fix has a test that failed before it and passes after it, against
stand-ins. The three routes closed under F-6 and the fault in N-2 rest on
behaviour of Samba and of its Python bindings that neither the reviewer nor
this project measured: that a module named as a path is loaded from that
file, that module options of those names run a program, that a string is cut
at a NUL, and that a server writes brackets inside a condition's string
unescaped. The fixes assume it. The change to the sign-in form was looked at
in a browser against a stand-in API. The reviewer has not yet seen this
release.

---

## 0.3.1 — 2026-12-08

A security release. The reviewer who went through the code in November came
back for 0.3.0 as released and reported two medium findings, seven low ones
and three notes; no critical and no high one. All of them are dealt
with here, one commit per finding. Nothing was added.

**Read this before upgrading.** Four things behave differently.

- A server without a configured realm may ask you to confirm one. The sign-in
  form learns the realm from an unauthenticated query, and that answer is no
  longer followed on its own: unless the installation names the realm —
  `SAMFSCON_REALM`, the `realm` of a profile, or the new
  `SAMFSCON_TRUSTED_REALMS` — the form shows it, marked as unverified, for you
  to confirm. Give every profile its realm and the question goes away.
- A server configured by name is connected to under that name. Until now the
  name the server reported about itself won.
- Clearing a risky server setting asks for confirmation, as setting it does.
- The HTTP API's `apply_to_children` is called `protected`, which is what it
  did. The API is internal; this matters only to a client of your own.

**Security review, December 2026.** Ronald Wiesinger - IT-Services (rowie.at)
reviewed release 0.3.0, commit 2c2d3dc, confirmed the November findings as
fixed, and reported:

- F-1, medium. With typed server addresses switched off, the unauthenticated
  probe still connected to any host, as long as the request also carried the
  id of some profile. A profile id now names the host; it does not license
  another.
- F-2, medium. The answer to that probe — anonymous and unsigned — chose the
  Kerberos realm the sign-in was sent to and the server name the session was
  built on. A taken-over server, or anybody between the container and it,
  could have the password-derived ticket request sent to a realm of their own,
  or the administrator's session built to another machine under the label of
  the chosen profile. See the first two points above.
- F-3. The realm in the request replaced the configured one of the default
  server, and the realm behind the @ of a user name, the host and the server's
  reported names were not checked for their shape. They are.
- F-4. The sign-in throttle counted an attempt after the KDC had answered, so
  attempts sent together all passed it: twenty of twenty reached the KDC. An
  attempt is counted when it starts. The account counter is per account and
  address, with a second, higher one per account; a successful sign-in no
  longer clears the address.
- F-5. Audit entries recorded that a share, a permission or a group had been
  changed and not what the change was. They carry it now, and what was asked
  for is recorded before the write, so a failed one leaves it behind.
- F-6. The API wrote any share option it was sent, `root preexec` included.
  Options that make the server run a command are refused; removing one is
  allowed, and the diagnostics report one that is there. Changing and deleting
  a share apply the name rule creating one applies. Deleting a share defined
  in the text smb.conf reported success and deleted nothing; it is refused.
- F-7. The permission editor read object and callback deny entries as allow,
  lost conditional entries, and on save rewrote entries it had not understood
  from the part it had. Such an entry is shown, cannot be changed in place,
  and is written back exactly as it arrived.
- F-8. With `SAMFSCON_REALM` set, every Kerberos sign-in failed with an
  internal error: the code read a settings field that does not exist. Present
  since the first commit.
- F-9. The image built the project with a setuptools fetched from PyPI
  unpinned and unhashed. The build tools have a hashed lock, the build cannot
  download, and the tools are removed afterwards. The frontend stage requires
  its lock file. The workflow's token is read-only unless a job asks for more.
- F-10 to F-12, notes. No raw library error text and no realm or workgroup
  before sign-in. The kinit fallback cannot take a user name for an option.
  The LSA policy handle is cached per access mask. The built-in administrator
  and guest are protected by RID, not only by name. Signing in again ends the
  session the browser had.

What was looked at and deliberately left is in SECURITY.md under "Known and
accepted": a server configured by address still takes its name from the
server, share options are held to a deny list rather than the catalogue, a
locked or expired account is still told so at sign-in, there is no total cap
on sign-ins in progress, logout takes no CSRF token, and inline styles are
allowed.

**Not verified.** None of this was run against a file server. Every fix has a
test that failed before it and passes after it, against stand-ins for the
server and the KDC. Two things the reviewer marked as unconfirmed were
measured — the failure with a configured realm, and pip fetching its build
backend — and four were not, because the fixes do not depend on the answer:
whether libkrb5 would have found a foreign realm's KDC over DNS, whether a
server refuses `global` as a share name, how often a server spells a
descriptor in the forms the editor mishandled, and whether the kinit fallback
is ever reached in this image. The reviewer's re-measurement of this release
is still to come.

---

## 0.3.0 — 2026-12-06

Three consoles that were placeholders in 0.2.0 are built, and an external
security review has been through the code. The second part is why this is
0.3.0 rather than 0.2.1: two defaults changed, and an installation that
upgrades without reading the next paragraph may find its sign-in form closed.

**Read this before upgrading.** Typing an arbitrary server address into the
sign-in form, and managing standalone servers, are now off unless switched on:
`SAMFSCON_ALLOW_CUSTOM_SERVERS=1` and `SAMFSCON_ALLOW_STANDALONE=1`. Both used
to default to on. With free entry on, anybody who reaches the sign-in page can
make the container open SMB connections to a host of their choosing before
signing in; a standalone session holds the password in memory for as long as
it lasts. Each is a trade somebody should decide to make. A form with no
default server, no profiles and no free entry now says so, and names the
setting, instead of offering a field the server would refuse.

**Security review, November 2026.** Ronald Wiesinger - IT-Services (rowie.at)
reviewed commit 4da4144 and reported three findings and six smaller ones. All
are fixed here:

- A realm from the unauthenticated sign-in body was written into the Kerberos
  configuration unchecked, and could override the realm of a server profile.
  Realms, KDC hosts and workgroups are now held to the shape of a name, in the
  target and again in the module that writes the file; a profile's realm is
  the profile's.
- The HTML page and the assets went out without CSP, HSTS or X-Frame-Options:
  one add_header in an nginx location drops every inherited one. The headers
  are in one file included at each level, and a test refuses a block that
  forgets it.
- The image installed its Python dependencies from version floors, unhashed,
  with pip left inside. It now installs from a hashed lock, removes pip and
  fails the build if pip can still be imported; Debian's packages are
  refreshed daily and the build fails on a pending security update.
- /api/v1/info described the deployment and counted signed-in administrators
  before sign-in; it now carries the two fields the form reads. The API
  documentation is served only with `SAMFSCON_API_DOCS=1`. The two identity
  lookups carry the CSRF check. The sign-in throttle runs before the network
  probe and counts failed probes. An unknown account and a wrong password get
  the same answer. The compose file no longer hands test passwords into the
  container, for integration tests that never existed.

SECURITY.md is new: how to report, what is in scope, what is known and
accepted.

**Folders and files.** A share's directories in a tree, the entries beside it,
permissions on any of them in a window of its own, and creating a folder. Not
a file manager: no upload, download or delete, on purpose.

**Diagnostics.** What stands out on the server, with the values each finding
was decided from; what could not be looked at, kept apart from what was found
and each with what to do about it; and how much of the server the report
speaks for. A share whose own directory refuses the signed-in account is a
finding now, asked of the server by opening a handle rather than worked out
from the entries that name the account.

**Server settings.** The registry's global section in seven tabs, with each
option marked safe, risky or read-only, and a guard that refuses a hosts list
or a dialect ceiling that would shut this console out. An option not in the
registry is shown as "not set here" and never as Samba's default: the text
smb.conf can set it too, and this console cannot read that file.

**Smaller.** Group membership can be edited. Ownership of a folder can be
taken where the account may. A new share whose directory is not writable says
so when it is created. Access-denied no longer advises a privilege that has
nothing to do with the operation. Sessions have a refresh button. The settings
form and the diagnostics block were laid out again to be readable.

**Fixed along the way.** A share's unreadable descriptor was shown as
"Everyone, full control" and written back on save. The registry's global
section was counted as a share, which hid the New share button. `hosts deny`
was documented as checked and never read.

**Not verified.** The security fixes were measured by unit tests and by CI
building the image; the reviewer re-measures them against a running instance.
The write paths for permissions, ownership, group membership and the server
settings have not been exercised against a live server outside their unit
tests, and nobody has clicked through the settings console's confirmation
dialogs against one. Minimising a property window was reported as not working
on one installation and could not be reproduced.

Nginx in this image is Debian's 1.26.3-3+deb13u11, which carries the fixes
for the HTTP/2 flaws published with nginx 1.30.7.

---

## 0.2.0 — 2026-08-23

The first release, and the one that makes this console feel like its sibling
again. SAMFSCON was forked from SAMADCON in August and inherited its shell;
ninety commits later that shell had been rebuilt there and not here. This
brings it across, and brings the release machinery with it.

**The console has a strip across the top.** Six consoles that used to be six
buttons in the left column, occupying the space a tree belongs in. The column
now shows what the open console navigates — for four of them, nothing, so it is
kept out of the grid rather than drawn empty. The boundaries between panes can
be dragged, and each console remembers its own widths.

**More than one thing can be open at once.** A share's property sheet opens in
a window with a title bar, a taskbar entry and a count on its console tab.
Comparing two shares' permissions was previously a matter of clicking back and
forth and remembering. A local group opens the same way, and it is the first
place a group's members are resolved from SIDs into names.

**Right-click works, and never offers what cannot be done.** No disconnect on a
session and no unlock on an account, because no endpoint performs either; no
delete on a share defined in the server's text smb.conf, because the server
would refuse it. The offer is a pure function with its own tests.

Deleting a share asks first. It never did, which was survivable while it meant
opening the share and reaching the footer; on a menu it is one click from the
row above it.

**Three faults inherited at the fork, all found by tools added here.**

The Kerberos ticket's expiry was read out of klist and stamped UTC, on the
assumption that the container runs in UTC — true as shipped and of nothing
else. With the offset running forwards the session outlived the ticket, so
calls failed partway through somebody's work rather than at the sign-in screen.
TZ is pinned now.

Sixteen advisories sat under the declared dependency floors, none of which an
audit of installed packages could have seen: `>=` resolves to the newest
release, so a fresh build was never exposed and a machine that installed months
ago was. python-multipart went entirely — declared from the first commit and
never used, since nothing here takes an upload.

The ports published on every interface the host has. They bind to loopback
now unless SAMFSCON_BIND says otherwise. **This changes an existing
installation**: a container reached from another machine stops answering until
that variable is set or a reverse proxy is put in front — which it can now be
told about, so the audit log records the caller rather than the proxy.

**What was not verified.** The interface changes were checked by measurement,
not by looking: pane geometry, the four grid shapes at two widths, the stacking
order and the parsed rule list, all read out of a browser that could not
produce a screenshot. Nobody has yet clicked through the new shell against a
running server. Milestone 1's write paths for share and file permissions remain
unexercised outside their unit tests, as they were in 0.1.0.

One defect this release found in itself is worth recording, because it is the
reason for the check that found it: a missing closing brace in the tab-strip
stylesheet made every later rule parse as a descendant of one selector,
including the window layer's. The build was green. Text search in the bundle
was green. Only reading the browser's own cssRules showed it.
