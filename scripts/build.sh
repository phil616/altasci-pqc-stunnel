#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
export LC_ALL=C

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
target=${1:?Usage: build.sh TARGET MANIFEST SOURCES BUILD_DIRECTORY}
manifest=$(realpath "${2:?Missing manifest}")
sources=$(realpath "${3:?Missing sources directory}")
work=$(realpath -m "${4:?Missing build directory}")
jobs=${JOBS:-$(nproc)}

case "$target" in
  linux-amd64) openssl_target=linux-x86_64; cross=; extension= ;;
  windows-amd64) openssl_target=mingw64; cross=x86_64-w64-mingw32-; extension=.exe ;;
  *) echo "Unsupported target: $target" >&2; exit 2 ;;
esac
[[ $(uname -m) == x86_64 ]]
if [[ -e $work ]]; then
  echo "Use a fresh build directory: $work" >&2
  exit 2
fi

mkdir -p "$work"/{bin,licenses,logs}
exec > >(tee "$work/logs/build.log") 2>&1
set -x
python3 "$repo/scripts/sources.py" verify --manifest "$manifest" --sources "$sources"
mapfile -t tags < <(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["stunnel"]["tag"], p["openssl"]["tag"], sep="\n")' "$manifest")
for tag in "${tags[@]}"; do
  tar -xzf "$sources/$tag.tar.gz" -C "$work"
done
prefix=$work/openssl-install
stunnel_src=$work/${tags[0]}
openssl_src=$work/${tags[1]}
patch --batch --forward --fuzz=0 -d "$stunnel_src" -p1 < "$repo/patches/0001-require-mldsa87-chain.patch"

if [[ $target == linux-amd64 ]]; then
  # Build the standalone CLI against musl before configuring the source tree for stunnel.
  mkdir -p "$work/openssl-cli/kernel-headers"
  cd "$work/openssl-cli"
  # Expose the Linux UAPI without adding the host glibc headers to musl's search path.
  ln -s /usr/include/linux /usr/include/asm-generic "/usr/include/$(gcc -print-multiarch)/asm" kernel-headers/
  CC=musl-gcc perl "$openssl_src/Configure" linux-x86_64 no-shared no-module no-dso no-engine \
    --prefix=/usr --openssldir=/etc/ssl -I"$PWD/kernel-headers" -static
  make -j"$jobs" build_sw
  cp apps/openssl "$work/bin/openssl"
  cp /usr/share/doc/musl/copyright "$work/licenses/musl.txt"
fi

cd "$openssl_src"
configure=("$openssl_target" no-shared --prefix="$prefix" --libdir=lib)
if [[ -n $cross ]]; then
  configure+=(--cross-compile-prefix="$cross")
fi
perl ./Configure "${configure[@]}"
make -j"$jobs" build_sw
make install_dev
if [[ -n $cross ]]; then
  cp "apps/openssl$extension" "$work/bin/openssl$extension"
fi
test -f "$prefix/lib/libssl.a" && test -f "$prefix/lib/libcrypto.a"

cd "$stunnel_src"
if [[ $target == linux-amd64 ]]; then
  PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig" CFLAGS='-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2' \
    LDFLAGS='-Wl,-z,relro,-z,now' \
    ./configure --with-ssl="$prefix" --disable-systemd --disable-libwrap
  make -C src -j"$jobs" stunnel
  cp src/stunnel "$work/bin/stunnel"
else
  make -C src -f mingw.mk -j"$jobs" mkdirs srcdir=. win32_arch=win64
  make -C src -f mingw.mk -j"$jobs" ../bin/win64/tstunnel.exe \
    srcdir=. win32_arch=win64 win32_targetcpu=x86_64 win32_ssl_dir="$prefix" \
    win32_cli_libs="-static $prefix/lib/libssl.a $prefix/lib/libcrypto.a -lws2_32 -lgdi32 -lcrypt32 -ladvapi32 -luser32 -lbcrypt -lssp"
  cp bin/win64/tstunnel.exe "$work/bin/stunnel.exe"
fi

"${cross}strip" --strip-debug "$work/bin/stunnel$extension" "$work/bin/openssl$extension"
"$repo/scripts/check-linkage.sh" "$target" "$work/bin/stunnel$extension" | tee "$work/logs/linkage.txt"
openssl_linkage_target=$target
if [[ $target == linux-amd64 ]]; then
  openssl_linkage_target=linux-amd64-static
fi
"$repo/scripts/check-linkage.sh" "$openssl_linkage_target" "$work/bin/openssl$extension" > "$work/logs/openssl-linkage.txt"

cp COPYING.md "$work/licenses/stunnel-COPYING.md"
cp COPYRIGHT.md "$work/licenses/stunnel-COPYRIGHT.md"
cp AUTHORS.md CREDITS.md "$work/licenses/"
cp "$openssl_src/LICENSE.txt" "$work/licenses/OpenSSL-LICENSE.txt"
if [[ -n $cross ]]; then
  for package in gcc-mingw-w64-x86-64-win32-runtime mingw-w64-x86-64-dev mingw-w64-common; do
    cp "/usr/share/doc/$package/copyright" "$work/licenses/$package.txt"
  done
fi

{
  "${cross}gcc" --version
  "${cross}ld" --version
  make --version
  patch --version
  perl -v
  python3 --version
  gpg --version
  uname -a
  cat /etc/os-release
  if [[ -n $cross ]]; then
    dpkg-query -W -f='${binary:Package} ${Version} (source: ${source:Package} ${source:Version})\n' \
      gcc-mingw-w64-x86-64-win32 gcc-mingw-w64-x86-64-win32-runtime mingw-w64-x86-64-dev mingw-w64-common
  else
    dpkg-query -W -f='${binary:Package} ${Version} (source: ${source:Package} ${source:Version})\n' \
      musl musl-dev musl-tools linux-libc-dev
  fi
} > "$work/logs/toolchain.txt"
python3 "$repo/scripts/package.py" metadata "$target" "$manifest" "$work" "$repo"
