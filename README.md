# acmepfblockerpatch

A patch for the pfSense **ACME** package. When a certificate uses the
**Standalone HTTP server** validation method, it temporarily opens TCP port 80
**above pfBlockerNG's rules** while ACME validates, then closes it again. It
also records the source IPs that Let's Encrypt validated from.

The patch number is the ACME package version it was built for. When the
package updates, a new patch is needed (see `AI_INSTRUCTIONS.md`).

| Patch | ACME package | Built on | Last tested |
|---|---|---|---|
| `acme/1.3.2.patch` | 1.3.2 | pfSense CE 2.9.2-RELEASE | 13 December 2026 |

## The problem

pfBlockerNG blocks whole countries on the WAN. Let's Encrypt doesn't publish
its validation IPs, and it validates each challenge from several places: its
primary datacenter plus several remote perspectives, mostly in AWS. When one
of those IPs is in a blocked country, validation fails.

The manual workaround is to add a "pass TCP/80 from any" rule, drag it above
pfBlockerNG's rules, renew, then delete the rule. Disabling it isn't enough,
because pfBlockerNG moves its own rules back to the top on every update.

## What the patch does

Every issue or renew goes through `issue_certificate()` in
`/usr/local/pkg/acme/acme.inc`, whether it comes from the GUI **Issue/Renew**
buttons, the nightly `renewall` cron job, or `acme_command.sh`. The patch wraps
the acme.sh call in that function:

1. **Opens port 80.** This only happens if the certificate has at least one
   enabled domain using *Standalone HTTP server*. The pass rule is loaded with
   `pfctl` into a sub-anchor of pfSense's built-in `userrules/*` anchor. pfSense
   evaluates that anchor before **all** floating and interface rules, so the
   rule is always above pfBlockerNG.
   - One rule is created per WAN, meaning every enabled interface with an IPv4
     gateway and an IPv4 address.
   - Each rule has its own `reply-to (interface gateway)`, so on multi-WAN,
     replies leave through the WAN the request came in on. If *Disable
     reply-to* is set under System > Advanced > Firewall & NAT, it is left out.
   - The patch never changes `config.xml` and never reloads the filter.
   - Example rule:
     `pass in log quick on ice0 reply-to ( ice0 148.76.24.1 ) inet proto tcp from any to (ice0) port 80 ridentifier 4100000080 flags S/SA keep state label "acmepfb WAN"`
2. **Runs acme.sh** exactly as the stock package does.
3. **Closes port 80.** The anchor is flushed 5 seconds after acme.sh returns,
   so late remote perspectives still get through. This happens inside a
   `finally` block, so it also runs on failure. A PHP shutdown function acts as
   a second safety net. Every run also flushes any of its anchors that a dead
   process left behind, and any older than 30 minutes.
4. **Records who connected.** The rule logs to `filter.log` with its own tracker
   ID (`4100000080`). An IP counts as **confirmed** when HAProxy's log shows it
   requesting `/.well-known/acme-challenge/` during the same window. Any other
   IP that connected during the window (scanners, for example) is recorded as
   **unconfirmed**.

IPv4 only. *Standalone TLS-ALPN* (port 443) is not handled.

## Files the patch writes

| File | What's in it |
|---|---|
| `/conf/acme_letsencrypt_ips/letsencrypt_ips.txt` | Confirmed Let's Encrypt validation IPs, one per line, sorted, merged across runs. Lines starting with `#` are comments. |
| `/conf/acme_letsencrypt_ips/validation_history.csv` | One line per IP per run: time (UTC), certificate, CA, result, interface, IP, confirmed/unconfirmed, and which `pfB_*` tables contain that IP (that is, which pfBlockerNG list would have blocked it). |
| `/var/db/pfblockerng/acme_letsencrypt_ips.txt` | A copy of the list, written only if pfBlockerNG is installed. pfBlockerNG only accepts local feed files from its own folders, so the copy goes here. |

`/conf` is on disk even with RAM disks enabled, so the list survives reboots.
IPs from other CAs (ZeroSSL, Buypass, …) are recorded in the history with
their CA name, but they are not added to the Let's Encrypt list.

The ACME output (GUI and cron) and the system log show what happened, tagged
`acmepfblockerpatch`.

## Requirements

- pfSense CE with the ACME package at the version in the patch file name.
- The port-80 listener must be on the WAN address. The patch opens port 80 *to*
  each WAN's interface address, and something (HAProxy, or ACME's own
  standalone listener on port 80) has to answer there.
- **To confirm IPs, HAProxy has to log request paths.** Go to Services >
  HAProxy > Frontend, edit the frontend that listens on port 80, and under
  logging:
  - **Detailed logging**: checked (`option httplog`)
  - **Don't log normal**: unchecked (otherwise successful requests, which is
    what a passing validation is, are not logged)

  Without these, the port is still opened and closed correctly and every IP is
  still recorded in the history, but none can be confirmed, so nothing is added
  to `letsencrypt_ips.txt`. The ACME log says when this is the case.

## Installing (System Patches package)

1. Install **System Patches** (System > Package Manager), if it isn't already.
2. Go to System > Patches > Add New Patch:
   - **Description**: `acmepfblockerpatch 1.3.2`
   - **URL/Commit ID**: `https://raw.githubusercontent.com/whit3y/acmepfblockerpatch/main/acme/1.3.2.patch`
   - **Path Strip Count**: `1`
   - **Base Directory**: `/`
   - **Ignore Whitespace**: unchecked
   - **Auto Apply**: your choice. It re-applies at boot.
3. Save, click **Fetch**, then **Test**. Test should say the patch can be
   applied cleanly. Then click **Apply**.

To remove it, click **Revert** on the same page.

When the ACME package is updated or reinstalled, `acme.inc` is replaced and the
patch is gone. Install the patch that matches the new version. The old patch
will fail **Test** against a new version on purpose.

## Feeding the list to pfBlockerNG (optional)

The list can be used as an extra source on a pfBlockerNG **Permit** IPv4
alias, for example a Let's Encrypt permit list you already have:

- Source: `/var/db/pfblockerng/acme_letsencrypt_ips.txt`
- State: ON, Header/Label: `ACME_LE_seen`

That keeps known validator IPs open even outside the patch's window.

## Repository layout

```
acme/<package version>.patch   one patch per ACME package version
tools/test_harness.php         runs the patch code through 8 scenarios on Linux
tools/fakepfctl.sh             fake pfctl used by the harness (never on a firewall)
AI_INSTRUCTIONS.md             how to rebuild the patch for a new ACME version
```
