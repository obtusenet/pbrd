<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Obtuse Networking LLC -->
# pbrd

pbrd is policy-based routing for an OpenBSD firewall with more than one uplink. Your
`pf.conf` sorts traffic into classes with tags (VoIP, backups, a SaaS provider,
everything else), and pbrd decides, class by class and for IPv4 and IPv6, which uplinks
each class leaves through. It moves a class when an uplink loses its link or its gateway,
loses packets, gets slow or jittery, fills up, or takes errors, and when another uplink
has become clearly faster to the class's destinations.

It uses only what OpenBSD has: pf's `route-to` with tables, the route socket, `ping`,
`netstat` and `pfctl`, driven by a perl daemon that needs nothing outside base. The
`fping` package is an optional probe engine.

## What it does

- **Classes** come from pf tags: `match in on $lan proto udp to port 5060 tag voip`.
  Every class has its own list of uplinks, in order of preference.
- **Modes per class:**
  - `failover`: the first uplink that is usable and meets the class's conditions;
  - `balance`: all of them, with a pf pool (`round-robin`, `least-states`, `random`,
    `source-hash`) or `pool weighted`, which shares new connections by the uplinks'
    weights;
  - `best-path`: the uplink with the best round-trip time, jitter or loss to the class's
    own probe targets, with a margin and a hold time so it doesn't flap.
- **Conditions:** `require loss<2% rtt<80ms jitter<20ms util<80% errors<10/s`, for every
  class or per class, with hysteresis (`down-after`, `up-after` cycles). Jitter is the
  delay variation over the window (the 95th percentile RTT minus the minimum, set by
  `jitter-percentile`), so one slow reply doesn't fail a link. If no uplink
  meets a class's conditions, the class falls back to the usable ones; a class is never
  left without a route.
- **Link and gateway changes** are seen on the route socket and act in well under a
  second; a link that comes back is held out for `link-up-hold`.
- **Return-path changes:** the reply TTL of every probe target is tracked per uplink; a
  lasting change (a reroute, another peering, another anycast site) is logged and shown
  in `pbrctl show`. It is reported only and changes no decision.
- **Existing connections:** `on-change keep` leaves them where they are; `on-change kill`
  kills their pf states, so UDP flows such as SIP and RTP move at once.
- **Your own rules:** with `steer-rules off`, pbrd writes no steering rules, and your
  pf.conf (per-zone anchors, for example) routes each class with
  `route-to <pbr_nh4_CLASS>`, so pf's one tag per packet stays free for your zones.
- **IPv6** with link-local gateways, through next-hop handles, and NAT66 to each uplink's
  current address through a table pbrd keeps up to date.
- **Operations:** `pbrctl check | generate | apply | show` shows every uplink's metrics,
  every condition and every class's decision with its reason; changes go to syslog with
  the reason (`class voip inet: wan1 -> wan2 (failover; wan1: fails loss<2%)`). When
  pbrd stops, pf keeps routing as last decided.
- **Stats for other tools:** `pbrctl -j show` prints the same facts as JSON, and pbrd's
  state file (`/var/db/pbr/state`) is a documented, versioned format (pbrd(8) STATE
  FILE), for a collector or exporter of your choice. `contrib/collectd-pbr` (installed
  in /usr/local/share/pbrd) feeds them to collectd through its Exec plugin.

## Requirements

- OpenBSD 8.0 with pf (it is developed and tested there; other releases may work).
- perl from base. `fping` from packages if you choose `engine fping`.
- IPv4 next hops are the uplinks' gateways. IPv6 needs a small unused prefix for
  next-hop handles (`nexthop inet6 fd00:0:0:ff00::/64`).

## Install

From the OpenBSD port in `packages/openbsd/net/pbrd`, or from source:

```sh
make test               # unit tests, on any host with perl 5.36
make install            # as root on the firewall: /usr/local, /etc/rc.d/pbrd
```

Then write `/etc/pbr.conf` (start from `/usr/local/share/examples/pbrd/pbr.conf`), tag
the classes in `/etc/pf.conf` and include the generated rules, and start the daemon:

```sh
pbrctl check
pbrctl apply            # writes /etc/pf.pbr.conf, loads pf.conf, fills the tables
rcctl enable pbrd
rcctl start pbrd
pbrctl show
```

`docs/INSTALL.md` has the steps in full, and `/usr/local/share/examples/pbrd/pf.conf`
is a complete pf.conf to go with the example configuration.

## A configuration

```
steer-on em2
nexthop inet  gateway
nexthop inet6 fd00:0:0:ff00::/64

health {
	interval 5s
	require loss<50%
}

uplink fiber {
	interface em0
	capacity 500M
	probe 192.0.2.1 2001:db8::1
}
uplink cable {
	interface em1
	capacity 100M
	probe 198.51.100.1 2001:db8:1::1
}

class voip {
	uplinks fiber cable
	mode failover
	require loss<2% rtt<80ms jitter<20ms
	on-change kill
}
class saas {
	uplinks cable fiber
	mode best-path
	probe 203.0.113.10 2001:db8:2::10
}
class default {
	tag pbr_default
	uplinks fiber cable
	mode failover
}
```

`pbr.conf(5)` describes every setting; `pbrd(8)` and `pbrctl(8)` the programs.

## How it works

pf does all the forwarding. The include that pbrctl and pbrd write has one rule per class
and address family, `pass in on $lan … tagged voip route-to <pbr_nh4_voip>`, and pbrd
changes only the contents of the tables, never the rules, so a decision takes effect with
one `pfctl -T replace`. `docs/DESIGN.md` explains the design and the reasons for it,
including what OpenBSD 8.0 allows and where it falls short.

## Source tree

| What | Where |
|---|---|
| Daemon and control program | `sbin/pbrd`, `sbin/pbrctl`, modules in `lib/PBR/` |
| Manual pages | `docs/pbrd.8`, `docs/pbrctl.8`, `docs/pbr.conf.5` |
| Example configurations | `etc/pbr.conf.sample`, `etc/pf.conf.sample` |
| Design and decisions | `docs/DESIGN.md` |
| Installing | `docs/INSTALL.md` |
| OpenBSD port | `packages/openbsd/net/pbrd` |
| Unit tests | `tests/unit/` (`make test`) |
| Contributing, security | `docs/CONTRIBUTING.md`, `docs/SECURITY.md` |

## Releases

Each release on GitHub has `pbrd-<version>.tar.gz`, made with `git archive` from the
release commit, and `pbrd-<version>.spdx.json`, an SPDX 2.3 software bill of materials
for it. The OpenBSD port's `distinfo` is made from the same file.

## Written by AI

pbrd's code, tests, packaging and documentation were written by an AI model: Anthropic's
Claude, working through Claude Code. A person directed the work. They decided what pbrd
should do and how it should behave, reviewed the changes, and had it tested on OpenBSD
8.0 with simulated ISPs: link loss, packet loss, delay, saturation and reboots.

The unit tests (`make test`) and the test results summarised in `docs/DESIGN.md` are how
the behaviour is checked. Like any software, pbrd may contain mistakes. It changes how a
firewall routes traffic, so read `docs/SECURITY.md`, try it on a test system before you
rely on it, and report problems.

## Licence

MIT; see `LICENSE`.
