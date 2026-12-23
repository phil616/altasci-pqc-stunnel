# Distribution notices

AltasCI PQC Stunnel is an independent build and distribution of stunnel and OpenSSL.

The combined executable is distributed under GPL-3.0-or-later. The stunnel
contribution is used under GPL version 3 pursuant to its GPL-2.0-or-later
grant. Upstream stunnel's license and OpenSSL linking exception are preserved in
`licenses/stunnel-COPYING.md`. OpenSSL 3.5 remains under Apache-2.0, reproduced
in `licenses/OpenSSL-LICENSE.txt`. The notices in the binary archive include
the stunnel copyright and attribution files and the relevant MinGW-w64 and GCC
runtime notices on Windows. Toolchain package and source versions appear in
the Windows build manifest.

The standalone `openssl-linux-amd64` executable statically links OpenSSL and
musl libc. Its notices are in `licenses/linux-amd64` in the source asset,
including `OpenSSL-LICENSE.txt` and `musl.txt`. The Linux build manifest identifies
the musl source package and version.

The AltasCI build, tests, configuration examples and patch are distributed
under GPL-3.0-or-later. The included `LICENSE` contains GPL version 3.

The source asset for each release contains the exact signed stunnel and OpenSSL
archives, their SHA-256 and OpenPGP files, the resolved versions manifest, and
the project tree at the released commit. The project tree contains every build
script and `patches/0001-require-mldsa87-chain.patch`, which adds an opt-in check
for certificate public-key and signature algorithms to stunnel. OpenSSL source
is built unchanged. The patch uses the existing stunnel verification callback
and OpenSSL's certificate APIs.

Upstream sources and license references

- [stunnel source and licensing](https://www.stunnel.org/free.html)
- [OpenSSL source and licensing](https://www.openssl-library.org/source/)
- [GPL and Apache 2.0 compatibility](https://www.apache.org/licenses/GPL-compatibility.html)
- [GCC Runtime Library Exception](https://www.gnu.org/licenses/gcc-exception-3.1.html)
