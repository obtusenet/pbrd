<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Obtuse Networking LLC -->
# Installing pbrd

OpenBSD 8.0 with pf. pbrd runs on base perl; the `fping` package is needed only for
`engine fping`.

1. Install pbrd, either from the port (`packages/openbsd/net/pbrd`, see its
   `pkg/README`), or from a release tarball or a checkout:

   ```
   # tar xzf pbrd-0.8.0.tar.gz && make -C pbrd-0.8.0 install
   ```

   This installs `pbrd` and `pbrctl` in /usr/local/sbin, the modules in
   /usr/local/libdata/perl5/site_perl/PBR, /etc/rc.d/pbrd, the man pages pbrd(8),
   pbrctl(8) and pbr.conf(5), examples in /usr/local/share/examples/pbrd, and
   /usr/local/share/pbrd/collectd-pbr (contrib: pbrd's metrics for collectd).
   `make test` in the same directory runs the unit tests.

2. Write /etc/pbr.conf, starting from /usr/local/share/examples/pbrd/pbr.conf, and check
   it:

   ```
   # install -m 640 /usr/local/share/examples/pbrd/pbr.conf /etc/pbr.conf
   # vi /etc/pbr.conf
   # pbrctl check
   ```

   IPv6 classes need `nexthop inet6 <prefix>`: a prefix the firewall doesn't otherwise
   use, for the next-hop handles (pbr.conf(5)).

3. In /etc/pf.conf, tag each class's traffic and include the generated rules after the
   tagging rules; NAT stays in pf.conf (/usr/local/share/examples/pbrd/pf.conf is a
   complete example):

   ```
   match in on $lan tag pbr_default
   match in on $lan proto udp to port 5060 tag voip
   include "/etc/pf.pbr.conf"
   ```

4. Write the include, load pf, start the daemon:

   ```
   # pbrctl apply
   # rcctl enable pbrd
   # rcctl start pbrd
   # pbrctl show
   ```

After a change to pbr.conf: `pbrctl check && pbrctl apply` (or `rcctl reload pbrd`).
`make uninstall` removes what `make install` installed; /etc/pbr.conf, /etc/pf.pbr.conf
and pf.conf are left alone. Logging: pbrd(8) LOGGING.
