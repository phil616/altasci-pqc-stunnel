#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
export LC_ALL=C
target=${1:?Missing target}
binary=${2:?Missing binary}

case "$target" in
  linux-amd64-static)
    header=$(readelf -hW "$binary")
    segments=$(readelf -lW "$binary")
    direct=$(readelf -dW "$binary")
    printf '%s\n%s\n%s\n' "$header" "$segments" "$direct"
    grep -q 'Class:.*ELF64' <<< "$header"
    grep -q 'Machine:.*Advanced Micro Devices X86-64' <<< "$header"
    grep -Eq 'Type:.*(EXEC|DYN)' <<< "$header"
    if grep -Eq '^[[:space:]]*INTERP[[:space:]]|\(NEEDED\)' <<< "$segments$direct"; then
      echo "Unexpected dynamic loader or shared library dependency" >&2
      exit 1
    fi
    ;;
  linux-amd64)
    header=$(readelf -h "$binary")
    grep -q 'Advanced Micro Devices X86-64' <<< "$header"
    direct=$(readelf -d "$binary")
    resolved=$(ldd "$binary")
    printf '%s\n%s\n' "$direct" "$resolved"
    if grep -Eiq 'lib(ssl|crypto)\.so|not found' <<< "$direct$resolved"; then
      exit 1
    fi
    printf 'Minimum glibc symbol version baseline: '
    readelf --version-info "$binary" | awk '/Name: GLIBC_[0-9]/ { for (i=1;i<=NF;i++) if ($i == "Name:") print $(i+1) }' | sort -V | tail -1
    ;;
  windows-amd64)
    imports=$(x86_64-w64-mingw32-objdump -p "$binary")
    grep -q 'file format pei-x86-64' <<< "$imports"
    dlls=$(awk '/DLL Name:/ { print tolower($3) }' <<< "$imports")
    [[ -n $dlls ]]
    printf '%s\n' "$dlls"
    # Static archives and standard Windows DLLs only.
    if grep -Ev '^(advapi32|bcrypt|crypt32|gdi32|kernel32|msvcrt|ntdll|ole32|psapi|secur32|shell32|user32|ws2_32)\.dll$' <<< "$dlls"; then
      exit 1
    fi
    ;;
  *) exit 2 ;;
esac
