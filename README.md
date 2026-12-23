# AltasCI PQC Stunnel

[简体中文](README.zh-CN.md) · [Releases](https://github.com/phil616/altasci-pqc-stunnel/releases) · [Actions](https://github.com/phil616/altasci-pqc-stunnel/actions)

An independent stunnel distribution with OpenSSL 3.5 LTS statically linked.
Each executable carries the same TLS implementation without relying on the
host's OpenSSL shared libraries. The build uses the upstream stunnel console
interface and the native OpenSSL default provider.

| Platform | Runtime |
| --- | --- |
| Linux amd64 | x86-64 ELF with glibc. Built and tested on Ubuntu 24.04. Debian 13 meets the build's glibc baseline. The exact minimum symbol version is in `linkage.txt`. |
| Windows amd64 | x86-64 PE console application. Built with MinGW-w64 and tested on the Windows Server 2025 runner. Windows 10 and 11 are compatibility targets. |

The Windows archive contains the console executable, which can be run directly
or integrated with a service manager. The Linux build uses normal system libc
and has stunnel's optional systemd socket activation and TCP wrappers disabled.
An external provider, a legacy module, or a FIPS module would require separate
installation and configuration.

## TLS profiles

OpenSSL 3.5 supplies the pure TLS 1.3 groups `MLKEM512`, `MLKEM768`,
`MLKEM1024` and the hybrid groups `X25519MLKEM768` and
`SecP384r1MLKEM1024`. It supports ML-DSA-44, ML-DSA-65 and ML-DSA-87
for signatures and X.509. Both example profiles require peer certificate
verification and authorize an explicit DNS identity on each side.

The [strict server](configs/cnsa2-server.conf) and
[strict client](configs/cnsa2-client.conf) select TLS 1.3,
`MLKEM1024`, `mldsa87` for both TLS signatures, and
`TLS_AES_256_GCM_SHA384`. A small stunnel patch adds
`requireMLDSA87Chain = yes` to enforce ML-DSA-87 public keys and certificate
signatures through the verified chain, including the trust anchor. Session
resumption is disabled in this profile. The [hybrid server](configs/hybrid-pqc-server.conf)
and [hybrid client](configs/hybrid-pqc-client.conf) offer the two hybrid groups
and use ML-DSA-87 for TLS authentication.

The strict profile targets the CNSA 2.0 core algorithm combination.
CNSA 2.0 and FIPS 140-3 certification are outside this project's scope.

## Install and connect

For the standalone OpenSSL CLI on Linux x86-64, download `openssl-linux-amd64`
and `SHA256SUMS` from the release. The CLI is a single ELF executable with
musl and OpenSSL statically linked. The default provider is built in. Commands
that use certificates, trust stores, or configuration can take those as inputs.

```sh
grep '  openssl-linux-amd64$' SHA256SUMS | sha256sum -c - &&
  chmod +x openssl-linux-amd64 && ./openssl-linux-amd64 version
```

Download your platform archive and `SHA256SUMS` from the release. Validate the
individual archive digest before extraction.

```sh
grep '  stunnel-pqc-linux-amd64.tar.gz$' SHA256SUMS | sha256sum -c -
tar -xzf stunnel-pqc-linux-amd64.tar.gz
cd stunnel-pqc-linux-amd64
./stunnel -version
```

```powershell
$name = 'stunnel-pqc-windows-amd64.zip'
$expected = ((Select-String -Path SHA256SUMS -SimpleMatch "  $name").Line -split '\s+')[0]
if ((Get-FileHash $name -Algorithm SHA256).Hash -ne $expected) { throw 'SHA-256 mismatch' }
Expand-Archive $name .
Set-Location stunnel-pqc-windows-amd64
.\stunnel.exe -version
```

For a minimal mTLS pair, issue two leaf certificates from an ML-DSA-87 issuing
CA under a dedicated ML-DSA-87 root. Give the server the DNS SAN
`server.pqc.example`, digitalSignature and serverAuth. Give the client
`client.pqc.example`, digitalSignature and clientAuth. The intermediate CA
needs CA basic constraints and keyCertSign. Each `*-chain.pem` contains the
corresponding leaf followed by its issuing CA. Put the root alone in
`root.pem`. Keep each private key with its own endpoint and restrict file
access. Reserve those SANs for the intended peers, since peer authorization
uses the issuing PKI and stunnel's `checkHost` matching rules.

Put the PEM files and keys beside the executable when using the example
relative paths. On Windows, the executable directory is the base for
relative certificate paths. On Linux, launch from that directory or use
absolute paths. Start the cleartext backend on `127.0.0.1:9000`. Run
`./stunnel configs/cnsa2-server.conf` in one terminal and
`./stunnel configs/cnsa2-client.conf` in another. On Windows use
`.\stunnel.exe .\configs\cnsa2-server.conf` and
`.\stunnel.exe .\configs\cnsa2-client.conf`. Connect your application to
`127.0.0.1:8080`. For separate hosts, update the server listener and client
destination for the deployment and restrict access to the cleartext endpoints.

From the client side, a compatible OpenSSL 3.5 CLI can inspect a fresh
handshake. The trace contains the negotiated group and both CertificateVerify
messages.

```sh
openssl s_client -connect 127.0.0.1:8443 -servername server.pqc.example \
  -verify_hostname server.pqc.example -verify_return_error -CAfile root.pem \
  -cert client.pem -cert_chain issuing.pem -key client.key \
  -tls1_3 -groups MLKEM1024 -sigalgs mldsa87 \
  -ciphersuites TLS_AES_256_GCM_SHA384 -trace
```

## Rebuild and test

A Linux amd64 builder needs GCC, binutils, GNU make, Perl, Python 3.11+, GnuPG,
Git, patch and standard build utilities. The standalone Linux CLI needs the
`musl-tools` and `linux-libc-dev` packages. The Windows cross-build needs the
MinGW-w64 x86-64 Win32 compiler, development files and binutils.
Ubuntu 24.04 packages include `build-essential`, `gcc-mingw-w64-x86-64-win32`
and `binutils-mingw-w64-x86-64`.

```sh
python3 scripts/sources.py resolve --locked --manifest .work/versions.json --sources .work/sources
bash scripts/build.sh linux-amd64 .work/versions.json .work/sources .work/linux
python3 scripts/test_tls.py --stunnel .work/linux/bin/stunnel --openssl .work/linux/bin/openssl \
  --manifest .work/versions.json --logs .work/linux/tests
bash scripts/build.sh windows-amd64 .work/versions.json .work/sources .work/windows
```

Run the same test command natively on Windows with both `.exe` files from
the cross-build and the resolved manifest. The test suite creates and removes
a disposable PKI. To reproduce a specific release, use its project tree and
resolved manifest from the source asset. Build inputs are pinned. Toolchain
versions and binary hashes are recorded for provenance.

Inspect direct and transitive dependencies with `readelf -d stunnel` and
`ldd stunnel`. For Windows run
`x86_64-w64-mingw32-objdump -p stunnel.exe` and inspect the DLL import table.
`scripts/check-linkage.sh` performs these checks and writes their output to the
packaged linkage report. The Linux package includes `openssl-linkage.txt`,
which records the check for an ELF interpreter and shared library dependencies.
The packaged TLS test results give the SHA-256 of both executables used by the suite.

## Updates and releases

On the default branch, **Build and release** checks upstream every six hours.
It reads the stunnel official stable downloads and OpenSSL's official 3.5 LTS
stable entry, including patch releases with security fixes. A new version of
either upstream triggers a release build. A published version pair with the
standalone OpenSSL asset skips the build. For a pair published before that
asset was added, the scheduled workflow publishes the next revision. New sources
are SHA-256 checked and signature verified against pinned primary key
fingerprints. The verified source artifact is shared between jobs, and each
build rechecks the signatures and hashes before extraction.

To run the same discovery manually, select **Run workflow** in Actions. Leave
the version fields blank to discover the current releases or enter explicit
stable versions to test. Leave **Publish** off to build and test without
publishing. With **Publish** selected on the default branch, a new version
pair or explicitly increased revision publishes as
`v<stunnel>-openssl<openssl>-r<revision>`. The release job checks the assets in
a draft before making it public. Public downloads are then checked in CI.
The discovery, build, native tests, packaging and release stages run within one
workflow.

The source archive carries the upstream archives, signatures, build scripts
and the stunnel patch. The release also carries SHA-256 checksums, the build
manifest, test results and an SPDX SBOM. See [distribution notices](NOTICE.md)
for the GPLv3 combination and preserved upstream licenses. For an upstream
signing-key rotation, verify the new fingerprint from the upstream project
before updating the allowlist in `scripts/sources.py`. A patch that stops
applying requires review against the new stunnel release.

Report build, package and profile issues with the release tag, platform and
sanitized logs. [Issue tracker](https://github.com/phil616/altasci-pqc-stunnel/issues)

[Upstream stunnel](https://www.stunnel.org/) · [Upstream OpenSSL](https://www.openssl-library.org/)
