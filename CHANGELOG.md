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
