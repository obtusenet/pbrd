# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
#
# pbrd: install, test and release. install and test work with BSD make and GNU make on
# the firewall itself; dist, snapshot, sbom and release need git and run on a
# development host.

PREFIX  ?= /usr/local
DESTDIR ?=
PERLLIB  = $(PREFIX)/libdata/perl5/site_perl
MANDIR   = $(PREFIX)/man
EXDIR    = $(PREFIX)/share/examples/pbrd
SHAREDIR = $(PREFIX)/share/pbrd
VERSION != perl -Ilib -MPBR::Version -e 'print $$PBR::Version::VERSION'
DISTNAME = pbrd-$(VERSION)
# installed files, for uninstall (pbr.conf, pf.conf and /var/db/pbr are the admin's)
INSTALLED = $(PREFIX)/sbin/pbrctl $(PREFIX)/sbin/pbrd /etc/rc.d/pbrd \
	$(MANDIR)/man5/pbr.conf.5 $(MANDIR)/man8/pbrd.8 $(MANDIR)/man8/pbrctl.8 \
	$(EXDIR)/pbr.conf $(EXDIR)/pf.conf $(SHAREDIR)/collectd-pbr

.PHONY: help test install uninstall dist snapshot sbom check-dist release

help:
	@echo "test           unit tests (any host with perl 5.36)"
	@echo "install        install pbrd, pbrctl, modules, rc.d/pbrd, man pages, examples (DESTDIR, PREFIX)"
	@echo "uninstall      remove what install installed (not /etc/pbr.conf or pf.conf)"
	@echo "dist           dist/$(DISTNAME).tar.gz from the committed tree (git archive HEAD)"
	@echo "snapshot       dist/pbrd-snapshot.tar.gz from the working tree, for testing"
	@echo "sbom           dist/$(DISTNAME).spdx.json for dist/$(DISTNAME).tar.gz"
	@echo "check-dist     dist/$(DISTNAME).tar.gz is exactly git archive of v$(VERSION)^"
	@echo "release        VERSION=x.y.z [SKIP_PUSH=1]: see tools/release.sh"

test:
	prove -l tests/unit

install:
	install -d $(DESTDIR)$(PREFIX)/sbin $(DESTDIR)$(PERLLIB)/PBR $(DESTDIR)$(EXDIR) $(DESTDIR)$(SHAREDIR)
	install -d $(DESTDIR)/etc/rc.d $(DESTDIR)$(MANDIR)/man5 $(DESTDIR)$(MANDIR)/man8
	install -m 0755 sbin/pbrctl sbin/pbrd $(DESTDIR)$(PREFIX)/sbin/
	install -m 0555 rc.d/pbrd $(DESTDIR)/etc/rc.d/pbrd
	install -m 0644 lib/PBR/*.pm $(DESTDIR)$(PERLLIB)/PBR/
	install -m 0444 docs/pbr.conf.5 $(DESTDIR)$(MANDIR)/man5/
	install -m 0444 docs/pbrd.8 docs/pbrctl.8 $(DESTDIR)$(MANDIR)/man8/
	install -m 0644 etc/pbr.conf.sample $(DESTDIR)$(EXDIR)/pbr.conf
	install -m 0644 etc/pf.conf.sample $(DESTDIR)$(EXDIR)/pf.conf
	install -m 0555 contrib/collectd-pbr $(DESTDIR)$(SHAREDIR)/
	@if [ -z "$(DESTDIR)" ] && command -v makewhatis >/dev/null; then makewhatis $(MANDIR); fi

uninstall:
	rm -f $(INSTALLED:%=$(DESTDIR)%)
	rm -rf $(DESTDIR)$(PERLLIB)/PBR
	-rmdir $(DESTDIR)$(EXDIR) $(DESTDIR)$(SHAREDIR)
	@if [ -z "$(DESTDIR)" ] && command -v makewhatis >/dev/null; then makewhatis $(MANDIR); fi

dist:
	mkdir -p dist
	git archive --format=tar.gz --prefix=$(DISTNAME)/ -o dist/$(DISTNAME).tar.gz HEAD

snapshot:
	mkdir -p dist
	git ls-files -z -c -o --exclude-standard | tar --null -T - --transform 's,^,pbrd-snapshot/,' -czf dist/pbrd-snapshot.tar.gz

sbom:
	tools/sbom.sh $(VERSION) dist/$(DISTNAME).tar.gz > dist/$(DISTNAME).spdx.json

check-dist:
	git archive --format=tar.gz --prefix=$(DISTNAME)/ v$(VERSION)^ | cmp - dist/$(DISTNAME).tar.gz
	@echo "dist/$(DISTNAME).tar.gz matches v$(VERSION)^"

release:
	tools/release.sh $(VERSION) $(SKIP_PUSH)
