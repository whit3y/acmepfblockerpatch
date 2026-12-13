# AI instructions: rebuild acmepfblockerpatch for a new ACME package version

Last updated: 13 December 2026 (ACME package 1.3.2, pfSense CE 2.9.2)

## Goal

Make `acme/<new version>.patch` for the new ACME package version. It must do
**exactly what the newest existing patch does**, rebased onto the new stock
`acme.inc`. Name the file after the package version as shown in
System > Package Manager (for example `1.3.3.patch`, or `1.4.0_1.patch` when
there's a port revision).

## Hard rules

- Don't change behavior unless the user asks. Carry the code block over
  verbatim from the newest patch in `acme/`. It sits between
  `acmepfblockerpatch - https://github.com/whit3y/acmepfblockerpatch` and
  `end acmepfblockerpatch`.
- The patch touches **one file**, `usr/local/pkg/acme/acme.inc`, in **two
  places**:
  1. The code block, inserted directly before
     `function issue_certificate($id, $force = false, $renew = false) {`
     inside `namespace pfsense_pkg\acme { ... }`.
  2. The `$result = $acmesh->signCertificate(...);` line near the end of
     `issue_certificate()`, wrapped like this (keep whatever arguments the new
     version passes):
     ```php
     $pfbctx = acme_pfb_open($certificate, $acmeserver);
     $result = false;
     try {
         $result = $acmesh->signCertificate(<same args as stock>);
     } finally {
         acme_pfb_close($pfbctx, $certificate, $acmeserver, $result);
     }
     ```
- Keep the heavy inline commenting. The user wants it.
- Patch header style (same as the user's other patch repos): `From: whit3y`
  with **no email address**, a trailing newline at the end of the file, and
  paths `a/usr/local/pkg/acme/acme.inc` (System Patches: strip count 1, base
  directory `/`).

## Source file: the user's firewall, never GitHub

The public `pfsense/FreeBSD-ports` mirror lags behind releases. In December
2026 it still had ACME 1.1_2 while firewalls ran 1.3.2. Use `acme.inc` from a
firewall that has the new version installed and **no patch applied**. If the
old patch is still applied, `patch -R` it first, or reinstall the package.

How it was read for 1.3.2 (pfSense GUI open in Chrome, read only):
- POST to `/diag_edit.php` with `action=load`, `file=/usr/local/pkg/acme/acme.inc`,
  and `__csrf_magic` (the JS global `csrfMagicToken`). The response is
  pipe-delimited and the file is base64 in field index 3.
- Large output gets truncated, so don't move the whole file through the page.
  Fetch the upstream `acme.inc` from raw.githubusercontent.com in the browser,
  line-diff it there, transfer only the diff, and rebuild locally.
- `get_page_text` **collapses runs of spaces**. Check the rebuild against a
  SHA-256 computed in the browser (`crypto.subtle.digest`), and fix any line
  that doesn't match (compare per-line FNV hashes).

## Checks before delivering

1. Make sure the things the patch relies on still exist in the new version:
   - `issue_certificate()` is still the single path for GUI Issue/Renew,
     `renewall` cron and `acme_command.sh -perform=issue|renew`.
   - The `standalone` method key, and domain items with `method` / `status`.
   - `$acmeserver` is still defined before the `signCertificate` call.
   - pfSense still emits `anchor "userrules/*"` before user rules
     (`grep -n userrules /tmp/rules.debug` on the firewall).
2. `php -l` on the patched file.
3. `patch -p1 --dry-run` and `git apply --check` against the stock file at
   `usr/local/pkg/acme/acme.inc`. Both must apply with no fuzz or offset
   warnings, and the result must be byte-identical to your patched file.
   `patch -R --dry-run` must also succeed.
4. Run `tools/test_harness.php` against the patched file (see the header of that
   file). Expect `FAILURES: 0`.
5. Optionally parse the rules on the firewall without loading them:
   `... | /sbin/pfctl -vn -a userrules/acme_http01_test -f -` (`-n` = parse
   only).
6. Update the table in `README.md` (patch, package version, pfSense version,
   date).

## Things that are settled (don't re-ask)

- Use a pf anchor, not a config.xml rule.
- Open on all WANs automatically (interfaces with an IPv4 gateway), each with
  its own reply-to.
- IPv4 only.
- An IP is "confirmed" only when HAProxy logged it requesting
  `/.well-known/acme-challenge/`.
- Only Let's Encrypt CAs (`acmeserver` key contains `letsencrypt`) feed
  `letsencrypt_ips.txt`.
