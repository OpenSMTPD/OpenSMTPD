# Threat model: OpenSMTPD

## What this project does and where untrusted input enters

OpenSMTPD is a mail server. smtpd(8) receives mail over SMTP, queues it on disk, and either delivers it
locally or relays it to other servers. This repository is the portable version; the code under
`usr.sbin/smtpd/` comes from OpenBSD, and `openbsd-compat/` holds what other systems lack, including bundled
copies of libtls, libasr (the DNS resolver) and imsg.

Attacker-controlled input, most exposed first:

- **SMTP clients**: anyone who can connect to port 25, without authentication. Commands and parameters,
  addresses, AUTH exchanges, the TLS handshake and client certificates, PROXY v2 headers on listeners that
  enable them, message headers and bodies.
- **SMTP servers we relay to**: a remote MX controls every reply it sends, including multi-line ones, which are
  also copied into envelopes and bounces. An attacker can make smtpd connect to them by causing a bounce.
- **DNS answers**: MX, A/AAAA and PTR, parsed by libasr and `unpack_dns.c`; TXT too in `smtpctl spf walk`.
- **Local users**: the control socket `/var/run/smtpd.sock` is world-writable by design; `smtpctl` is setgid
  `_smtpq` and is also `sendmail`, `mailq`, `makemap` and `newaliases`; the offline queue; `~/.forward`;
  `lockspool` is setuid root.
- **Mail content reaching delivery**: envelope data is expanded into the command line and environment of
  delivery programs (`mda_variables.c`, `mda_unpriv.c`).

Trusted: root, `smtpd.conf` and the files it names, and the filter and table programs the administrator
configured. A filter must still not be confusable by what an SMTP client sends through smtpd.

## Privilege separation

| process | user | chroot | role |
|---|---|---|---|
| parent | root | no | forks deliveries and filters, authenticates users, feeds the offline queue |
| dispatcher | `_smtpd` | `/var/empty` | all SMTP traffic in and out, reads the network |
| control | `_smtpd` | `/var/empty` | the local control socket |
| ca | `_smtpd` | `/var/empty` | holds the TLS private keys, signs for the dispatcher |
| scheduler | `_smtpd` | `/var/empty` | decides what to deliver when |
| lka | `_smtpd` | no | DNS, tables, aliases, `.forward`, rules, filters |
| queue | `_smtpq` | `/var/spool/smtpd` | the on-disk queue |

They talk over imsg. pledge(2) and unveil(2) only exist on OpenBSD; on other systems, including the one in this
image, users and chroot are the whole sandbox. A compromised unprivileged process is assumed possible: getting
from there to root through the parent's imsg handlers, or to the private keys held by `ca`, is a vulnerability
in its own right.

Local deliveries run as the recipient, or as the user the action names. Only delivery to an mbox may run as root.

## Components that matter most / least

Most:

- `smtp_session.c`, `rfc5322.c`, `to.c`, `util.c`, `envelope.c`, `proxy.c`, `srs.c`: inbound parsing
- `mta_session.c`, `mta.c`, `bounce.c`: outbound sessions and remote replies
- `ioev.c`, `iobuf.c`, `mproc.c`, and imsg in `openbsd-compat/`: buffering and IPC
- `smtpd.c`, `mda_unpriv.c`, `mda_variables.c`, `mda_mbox.c`: what runs as root or picks the user and command
- `lka_session.c`, `lka_filter.c`, `aliases.c`, `forward.c`, `ruleset.c`: who receives mail, and relay decisions
- `unpack_dns.c`, `openbsd-compat/libasr/`: DNS parsing
- `control.c`, `smtpctl.c`, `enqueue.c`, `makemap.c`, `contrib/libexec/`: the local attack surface

Less: `openbsd-compat/libtls/`, a copy of LibreSSL's; still in scope where our copy or our use of it differs.

Out of scope: `smtpscript/` and `regress/` (test tools), `ci/`, `.github/`, `.builds/`, and the build system.

## How to exercise it

- The tree is configured and built in place in `/src`, with debug info and frame pointers, PAM and the
  Berkeley DB table backend enabled, and installed under `/usr/local`. The daemon is
  `/usr/local/sbin/smtpd`, its configuration `/etc/mail/smtpd.conf`.
- `smtpd -dv` runs it in the foreground; add `-T smtp`, `-T expand`, `-T rules` and so on for traces, `-n` to
  check a configuration. It must be started as root.
- `make regress REGRESS_STRICT=yes` runs the regress suite against the *installed* smtpd, so run `make install`
  after a change. Stop any other smtpd first. Tests run one at a time and use loopback.
- There is no network, so test relaying against a local server with an explicit `relay host smtp://127.0.0.1:2525`.
- For a sanitizer build, `make distclean`, rerun `./configure` with the Dockerfile's options and
  `CFLAGS="-g -O1 -fsanitize=address -fno-omit-frame-pointer"`, then `make install`. Run it with
  `ASAN_OPTIONS=detect_leaks=0`: smtpd does not free everything before it exits, and the regress suite fails on
  the leak reports.

## How you rate severity

- **critical**: code or command execution as root or as any local user, from the network, whether from an SMTP
  client or from a server we connect to. CVE-2020-7247 and CVE-2020-8794 are the reference.
- **high**: remote memory corruption or out-of-bounds read in any process, even without a demonstrated exploit;
  local escalation to root or to another user; authentication bypass; an open relay under a configuration that
  should not be one; disclosure of private keys, credentials or other users' mail; escape from an unprivileged
  process to root; accepted mail lost or silently discarded.
- **medium**: a remote unauthenticated client or server that makes smtpd exit, since the daemon does not restart
  itself; SMTP smuggling or header injection that changes how a message is interpreted downstream; escalation to
  `_smtpq` or `_smtpd` alone.
- **low**: a local user making smtpd exit; a remote client causing excessive memory or CPU use beyond the
  configured limits.

## Anything to leave alone

- Outbound TLS is opportunistic and does not verify certificates unless the configuration asks for it. This is
  how SMTP between servers works.
- The world-writable control socket: report what a user can do through it, not its mode.
- Anything that needs root, or write access to `smtpd.conf`, the tables or the programs it names.
- An assertion or `fatal()` reachable only from a trusted process that has not been compromised.
- Resource use by as many connections as the configured limits allow.
- Missing pledge or unveil outside OpenBSD.
