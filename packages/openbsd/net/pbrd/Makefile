# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC

COMMENT =		policy-based routing daemon for pf

V =			0.12.0
DISTNAME =		pbrd-${V}
CATEGORIES =		net

HOMEPAGE =		https://github.com/obtusenet/pbrd

MAINTAINER =		Code <code@obtusenet.com>

# MIT
PERMIT_PACKAGE =	Yes

SITES =			https://github.com/obtusenet/pbrd/releases/download/v${V}/

# perl scripts and modules from base perl; the fping package is an optional
# probe engine (pbr.conf "engine fping"), so it is not a dependency
NO_BUILD =		Yes
PKG_ARCH =		*

PERLDIR =		${PREFIX}/libdata/perl5/site_perl/PBR

do-install:
	${INSTALL_SCRIPT} ${WRKSRC}/sbin/pbrd ${WRKSRC}/sbin/pbrctl ${PREFIX}/sbin/
	${INSTALL_DATA_DIR} ${PERLDIR}
	${INSTALL_DATA} ${WRKSRC}/lib/PBR/*.pm ${PERLDIR}/
	${INSTALL_MAN} ${WRKSRC}/docs/pbr.conf.5 ${PREFIX}/man/man5/
	${INSTALL_MAN} ${WRKSRC}/docs/pbrd.8 ${WRKSRC}/docs/pbrctl.8 \
	    ${PREFIX}/man/man8/
	${INSTALL_DATA_DIR} ${PREFIX}/share/examples/pbrd
	${INSTALL_DATA} ${WRKSRC}/etc/pbr.conf.sample \
	    ${PREFIX}/share/examples/pbrd/pbr.conf
	${INSTALL_DATA} ${WRKSRC}/etc/pf.conf.sample \
	    ${PREFIX}/share/examples/pbrd/pf.conf
	${INSTALL_DATA_DIR} ${PREFIX}/share/pbrd
	${INSTALL_SCRIPT} ${WRKSRC}/contrib/collectd-pbr ${PREFIX}/share/pbrd/

do-test:
	cd ${WRKSRC} && prove -l tests/unit

.include <bsd.port.mk>
