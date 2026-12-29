# SMBxFS dependency and binary provenance review

## runtime changes

The one-shot loader uses FreeBSD libmd and OpenSSL HMAC for credential
import. Kernel login uses FreeBSD MD5, SHA-256, SHA-512 and Rijndael
interfaces. No external implementation was copied into login.c. The new
module and loader were tested on amd64. The historical binary audit below
does not certify the revised binaries.


The client includes kernel tracing and a shell collector using FreeBSD base utilities.
The binary review below describes the earlier build. Recheck new binaries before redistribution.
This review covers an earlier build on FreeBSD 14.5-RELEASE and 15.2-RELEASE,
GENERIC amd64. The packaging revision adds notices and does not
change C code. The original SMBxFS sources retain BSD-2-Clause. See ../LICENSE,
AUTHORS and THIRD_PARTY_NOTICES. Preserve those files with redistributions.

## Code emitted from headers

The following counts are distinct (header, function) pairs with address
ranges in optimized DWARF data. Counts are the same for both releases.
They describe emitted code, including inline instances. They are not counts
of calls at runtime. Header terms are recorded conservatively by file.

| Binary | FreeBSD header | Pairs | Notice |
| --- | --- | ---: | --- |
| smbxfs.ko | amd64/include/atomic.h | 7 | BSD-2-Clause |
| smbxfs.ko | amd64/include/pcpu_aux.h | 1 | BSD-2-Clause |
| smbxfs.ko | opencrypto/cryptodev.h | 4 | Keromytis/Leffler permission notice and three-clause BSD terms |
| smbxfs.ko | sys/endian.h | 8 | BSD-2-Clause |
| smbxfs.ko | sys/hash.h | 1 | BSD-2-Clause |
| smbxfs.ko | sys/mbuf.h | 3 | BSD-3-Clause |
| smbxfs.ko | sys/refcount.h | 5 | BSD-2-Clause |
| smbxfs.ko | vm/uma.h | 1 | BSD-2-Clause |
| mount_smbxfs | _ctype.h | 1 | BSD-3-Clause |
| mount_smbxfs | sys/endian.h | 6 | BSD-2-Clause |

The four OpenCrypto helpers are crypto_use_buf, crypto_use_mbuf and their
underscore-prefixed counterparts. The mbuf helpers are m_free, m_get and
m_snd_tag_rele. The character conversion is __sbtoupper. Endian functions
also exist in the project's own kmod/x.h. They are counted separately.
No OpenSSL header function with an address range appeared in this sample.

## Startup objects and providers

The helper link map includes FreeBSD crt1.o, crti.o, crtbegin.o, crtend.o
and crtn.o. The amd64 and common startup files include BSD-1-Clause
and BSD-2-Clause notices. The FreeBSD startup objects are linked into the
helper. No static library member was seen in the helper link maps.

| Provider | 14.5 | 15.2 | Role |
| --- | --- | --- | --- |
| FreeBSD libc | libc.so.7 | libc.so.7 | OS services, multiple licenses |
| OpenSSL 3 | libcrypto.so.30 | libcrypto.so.35 | Authentication and session setup, Apache-2.0 |
| FreeBSD libmd | libmd.so.6 | libmd.so.7 | RSA Data Security, Inc. MD4 Message-Digest Algorithm, RSA-MD |

The shared libraries above are loaded dynamically. The package does not
supply them. A different SSL_DEFAULT can change the linked provider.
FreeBSD resolves module symbols at load time. The kernel supplies VFS,
sockets, OpenCrypto and MD5Init, MD5Update, MD5Final. For the RSA Data
Security, Inc. MD5 Message-Digest Algorithm, the 14.5 implementation
(sys/kern/md5c.c) carries RSA-MD terms. The 15.2 implementation
(sys/crypto/md5c.c) carries BSD-2-Clause. Both sys/md5.h interfaces
retain RSA-MD notices. The module does not embed those implementations.

## Other build inputs and limits

The notice file also preserves interface notices such as sys/kernel.h
(BSD-4-Clause), VM headers (BSD-3-Clause AND MIT-CMU), ISC terms,
and the vnode interface generator notices. Header inclusion alone does
not establish which license applies to a particular instruction. The
Berkeley acknowledgement is retained conservatively. Review any applicable
advertising conditions when preparing promotional material.

Samba and QEMU are external test infrastructure. Neither is shipped.
No Apple or Samba implementation was identified in the project sources.
The review does not certify the provenance of every line.

Diagnostic builds used FreeBSD Clang 21.1.8, the Poudriere compile flags
and -gdwarf-4, plus a helper linker map. Executable ELF sections matched
the original packaged binaries byte for byte. The audit used source paths,
DWARF subprogram and inline ranges, link maps, dynamic dependencies and
unresolved symbols. Debug metadata can omit macros, generated operations,
folded fragments and compiler-generated sequences. No inference of exclusive
ownership follows from an absent match. Repeat the analysis after changing
architecture, toolchain, kernel sources, build flags or library providers.
