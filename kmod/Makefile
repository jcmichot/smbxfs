# SPDX-License-Identifier: BSD-2-Clause
# vfs.c includes the protocol and VFS fragments in dependency order.
# All dialects share one module, one mount ABI and one sysctl namespace.
KMOD=	smbxfs
SRCS=	vfs.c policy.c wire.c login.c vnode_if.h

.include <bsd.kmod.mk>
