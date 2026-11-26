<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Obtuse Networking LLC -->
# Security policy

pbrd runs as root on a firewall and writes pf rules and tables, so a flaw in it can
misroute or expose traffic. Please report a suspected vulnerability privately.

## Reporting

Use either:

- GitHub's private vulnerability reporting: **Report a vulnerability** on the
  [Security tab](https://github.com/obtusenet/pbrd/security);
- mail to **code@obtusenet.com** with "pbrd security" in the subject.

Include:

- the version (`pbrd -V`), the OpenBSD release, and the relevant parts of `pbr.conf`
  and `pf.conf`;
- what an attacker can do, and the steps or a test that shows it;
- whether you want to be credited, and how.

Don't open a public issue or pull request for a vulnerability until a fix is released.

## What to expect

- An acknowledgement within 7 days.
- An assessment within 30 days: whether it is a vulnerability, how severe it is, and the
  plan for it.
- A fix in a new release. The release notes describe the problem, with credit if you
  want it, once the fix is out.

A coordinated disclosure date can be agreed. Without one, details are published when the
fix is released, or 90 days after the report, whichever is first.

## Supported versions

Only the latest release gets security fixes. pbrd is pre-1.0 and has no long-term
branches.

## In scope

- pbrd, pbrctl and their modules, the rc.d script and the OpenBSD port.
- The generated pf include: rules or tables that let traffic bypass the administrator's
  pf.conf, route it out of an uplink it should not use, or leave with another uplink's
  source address.
- Anything a host on the network can send (probe replies, route socket events caused by
  DHCP or router advertisements) that makes pbrd misbehave.
- The example configurations, where a deployment that follows them would be exposed.

## Out of scope

- A deployment that ignores the documentation, for example a pbr.conf or state
  directory writable by others than root. `/etc/pbr.conf` is trusted: root writes it.
- Traffic policy itself: pbrd routes what pf.conf tags; filtering is pf.conf's job.
- Documented limits (`docs/DESIGN.md`), such as traffic from a dead uplink's address
  leaving through another uplink until pbrd reacts to the loss of carrier (R14).
- Bugs in OpenBSD, perl or fping, unless pbrd uses them in a way that makes them
  exploitable. Report those upstream.

## The code was written by AI

pbrd was written by an AI model under a person's direction (see `README.md`). Review it
accordingly. Reports are welcome even when they're uncertain.
