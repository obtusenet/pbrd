<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Obtuse Networking LLC -->
# Contributing to pbrd

Pull requests and issues are welcome. Contributions are accepted under the MIT licence
(`LICENSE`), as the rest of pbrd is. No sign-off or agreement is needed.

Report a security problem privately, as `docs/SECURITY.md` describes, not in an issue or
pull request.

## Before a pull request

1. **Open an issue first for anything large:** a new setting, mode, probe engine or
   change of behaviour. pbrd prefers small, explicit choices (see "Design rules"), and
   agreeing the design first saves rewriting.
2. **Test:**

   ```sh
   make test     # unit tests: parsing, policy, pf generation, metrics, states,
                 # man page form, licence headers
   ```

   `make test` must pass, and runs on any host with perl 5.36. Add a test for what you
   change. Command output the code parses (ifconfig, route, netstat, ping, fping,
   pfctl) goes into `tests/unit/data/` as captured on OpenBSD. A change to what pbrd
   does on a firewall also needs testing on one: say how you tested it.
3. **Update the documentation in the same change:** the manual pages in `docs/`,
   `etc/pbr.conf.sample` for settings, and `docs/DESIGN.md` for a new decision (add a
   numbered row to its decisions table).
4. **One topic per pull request,** with a description of what changes, why, and how you
   tested it.

## Design rules

- **Base system first.** pbrd uses OpenBSD's own tools (pf, route, ping, netstat) and
  perl's core modules. A package is acceptable as an option (fping), never as a
  requirement.
- **pf decides at runtime through tables.** The generated rules depend only on
  pbr.conf; decisions change table contents. Never reload rules to act on an event.
- **Expose facts, and let configuration decide policy.** Prefer a setting with a
  documented default over automatic behaviour. Be consistent rather than clever.
- **Every decision has a reason** that is logged and shown by `pbrctl show`.
- **Never leave a class without a route** (fallback, D19), and never steer traffic to or
  from the firewall itself, link-local or multicast addresses (`<pbr_local>`).
- **IPv4 and IPv6 alike.** Every feature works and is tested for both families.

## Style

- perl 5.36 (`use v5.36`, signatures), core modules only. Commands are run as argument
  lists, never through a shell. Comments say why rather than what.
- Manual pages in mdoc; text lines of at most 80 bytes (`mandoc -T lint -W style`).
- Every file starts with:

  ```
  # SPDX-License-Identifier: MIT
  # Copyright (c) 2026 Obtuse Networking LLC
  ```

  in the file's comment syntax, after a `#!` line if there is one. `make test` checks it.
