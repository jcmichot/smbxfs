# SPDX-License-Identifier: BSD-2-Clause
# Build the kernel and user-space parts separately. Never pass user-space
# OpenSSL headers or library paths to the kernel compiler.
CC?=		cc
CFLAGS?=	-O2
OPENSSLINC?=	/usr/include
OPENSSLLIB?=	/usr/lib
WARNINGS=	-Wall -Wextra

BUILD_HOST_OS!=	uname -s
SMBXFS_VERSION!=	cat VERSION
SHARED_SRC=	kmod/policy.c kmod/wire.c
HELPER_SRC=	tools/mount_smbxfs.c tools/auth.c ${SHARED_SRC}
HELPER_HDR=	VERSION tools/auth.h kmod/session.h kmod/x.h tools/nsmbrc.inc tools/local.inc
UNIT_TESTS=	tests/local_access tests/portable tests/credit tests/compound tests/ntlm_time tests/diagnostic tests/nsmbrc tests/shares tests/login_case tests/table
VM_TESTS=	tests/roundtrip tests/ops tests/locks tests/multilock tests/endlock \
		tests/lockrate tests/lockcut tests/cache tests/bench \
		tests/rate tests/edges tests/many tests/shared tests/cycle \
		tests/directory_io tests/refresh tests/four tests/recovery tests/projection tests/muxfault \
		tests/poolbench tests/readpool tests/stripe tests/ahead

.PHONY: all module helper check tests clean
all: module helper

module:
	${MAKE} -C kmod all

helper: tools/mount_smbxfs tools/smbxutil

tools/smbxutil: tools/smbxutil.c tools/table.inc tools/login_case.h tools/shares.inc tools/rap.inc kmod/discovery.h ${HELPER_HDR} tools/auth.c ${SHARED_SRC}
	${CC} ${CPPFLAGS} -I${OPENSSLINC} ${CFLAGS} ${WARNINGS} \
	    -DSMBXFS_VERSION='"${SMBXFS_VERSION}"' -o $@ tools/smbxutil.c tools/auth.c \
	    ${SHARED_SRC} ${LDFLAGS} -L${OPENSSLLIB} -lcrypto -lmd

tools/mount_smbxfs: ${HELPER_SRC} ${HELPER_HDR}
	${CC} ${CPPFLAGS} -I${OPENSSLINC} ${CFLAGS} ${WARNINGS} \
	    -DSMBXFS_VERSION='"${SMBXFS_VERSION}"' -o $@ ${HELPER_SRC} ${LDFLAGS} -L${OPENSSLLIB} -lcrypto -lmd

# The default checks need neither a network connection nor root privileges.
.if "${BUILD_HOST_OS}" == "FreeBSD"
check: helper
.endif
check: ${UNIT_TESTS}
	@set -e; for prog in ${UNIT_TESTS}; do ./$$prog; done
.if "${BUILD_HOST_OS}" == "FreeBSD"
	@sh tests/helper.sh
.endif

tests/portable: tests/portable.c ${SHARED_SRC} kmod/x.h
	${CC} ${CPPFLAGS} -Ikmod ${CFLAGS} ${WARNINGS} -UNDEBUG \
	    -o $@ tests/portable.c ${SHARED_SRC} ${LDFLAGS}

tests/local_access: tools/local.inc kmod/session.h
tests/table: tools/table.inc
tests/login_case: tools/login_case.h kmod/discovery.h kmod/session.h
tests/shares: tools/shares.inc tools/rap.inc kmod/x.h
tests/nsmbrc: tools/nsmbrc.inc
tests/credit: kmod/credits.h kmod/session.h kmod/x.h
tests/compound: kmod/session.h kmod/compound.h kmod/x.h
tests/ntlm_time: kmod/ntlm_time.h kmod/x.h
tests/diagnostic: kmod/diagnostic.h kmod/x.h

# Build the destructive integration programs only on explicit request.
# They are never installed or run by this Makefile.
tests: check ${VM_TESTS}

.for prog in tests/local_access tests/table tests/login_case tests/shares tests/nsmbrc tests/credit tests/compound tests/ntlm_time tests/diagnostic ${VM_TESTS}
${prog}: ${prog}.c
	${CC} ${CPPFLAGS} -Ikmod ${CFLAGS} -Wall -UNDEBUG \
	    -o $@ ${prog}.c ${LDFLAGS}
.endfor

# "make tests/format_bench" exercises the terminal renderer only.
tests/format_bench: tests/format_bench.c tools/table.inc
	${CC} ${CPPFLAGS} ${CFLAGS} ${WARNINGS} -Itools -o $@ tests/format_bench.c ${LDFLAGS}

# Keep the wire codec in a separate translation unit, as in the actual tools.
tests/encode_bench: tests/encode_bench.c kmod/wire.c kmod/x.h
	${CC} ${CPPFLAGS} ${CFLAGS} ${WARNINGS} -Ikmod -o $@ tests/encode_bench.c kmod/wire.c ${LDFLAGS}

# Optional application test against the public SQLite development package.
# The kernel module and mount helper have no SQLite dependency.
SQLITE_PREFIX?= /usr/local
tests/sqltest: tests/sqltest.c
	${CC} ${CPPFLAGS} ${CFLAGS} ${WARNINGS} -I${SQLITE_PREFIX}/include \
	    -o $@ tests/sqltest.c ${LDFLAGS} -L${SQLITE_PREFIX}/lib -lsqlite3

clean:
	${MAKE} -C kmod clean
	rm -f tools/smbxutil tools/mount_smbxfs tests/sqltest tests/format_bench tests/encode_bench ${UNIT_TESTS} ${VM_TESTS}

# Keep the optional mount wrapper out of the default command search path.
PREFIX?=	/usr/local
MANDIR?=	${PREFIX}/share/man
KMODDIR?=	/boot/kernel
INSTALL?=	/usr/bin/install

.PHONY: install install-files
.if !defined(NO_BUILD)
install: all
.endif
install:
	${MAKE} install-files

# Also usable by packaging tools after a separate build.
install-files:
	${INSTALL} -d -m 755 ${DESTDIR}${KMODDIR} ${DESTDIR}${PREFIX}/sbin \
	    ${DESTDIR}${PREFIX}/libexec/smbxfs ${DESTDIR}${MANDIR}/man4 \
	    ${DESTDIR}${MANDIR}/man8
	${INSTALL} -m 555 kmod/smbxfs.ko ${DESTDIR}${KMODDIR}/
	${INSTALL} -m 555 tools/smbxutil tools/mount_smbxfs tools/smbxfs-trace ${DESTDIR}${PREFIX}/sbin/
	${INSTALL} -m 555 tools/mount ${DESTDIR}${PREFIX}/libexec/smbxfs/
	${INSTALL} -m 444 docs/smbxfs.4 ${DESTDIR}${MANDIR}/man4/
	${INSTALL} -m 444 docs/smbxutil.8 docs/mount_smbxfs.8 ${DESTDIR}${MANDIR}/man8/
