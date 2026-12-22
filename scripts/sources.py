# SPDX-License-Identifier: GPL-3.0-or-later
"""Discover stable releases and verify their official source archives."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
PROJECTS = {
    "stunnel": {
        "index": "https://www.stunnel.org/downloads.html",
        "pattern": r"stunnel-([0-9]+\.[0-9]+)\.tar\.gz",
        "repo": "mtrojnar/stunnel",
        "url": "https://www.stunnel.org/downloads/archive/{major}.x/{tag}.tar.gz",
        "keys": "https://www.stunnel.org/pgp.asc",
        "signers": {"AC915EA30645D9D3D4DAE4FEB1048932DD3AAAA3"},
    },
    "openssl": {
        "index": "https://www.openssl-library.org/source/",
        "pattern": r"openssl-(3\.5\.[0-9]+)\.tar\.gz",
        "repo": "openssl/openssl",
        "url": "https://github.com/openssl/openssl/releases/download/{tag}/{tag}.tar.gz",
        "keys": "https://www.openssl-library.org/source/pubkeys.asc",
        "signers": {
            "B146647E45A7B33947AB226B2A2C87D161692D40",
            "BA5473A2B0587B07FB27CF2D216094DFD0CB81EF",
        },
    },
}


def fetch(url, destination=None):
    request = Request(url, headers={"User-Agent": "AltasCI-PQC-Stunnel"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=90) as response:
                if destination is None:
                    return response.read().decode()
                temporary = destination.with_suffix(destination.suffix + ".part")
                with temporary.open("wb") as output:
                    shutil.copyfileobj(response, output)
                temporary.replace(destination)
                return
        except (URLError, TimeoutError) as error:
            if attempt == 2 or (isinstance(error, HTTPError) and error.code < 500):
                raise
            time.sleep(2 ** attempt)


def source_identity(name, version):
    project = PROJECTS[name]
    tag = f"{name}-{version}"
    if not re.fullmatch(project["pattern"], tag + ".tar.gz"):
        raise ValueError(f"Unsupported stable version: {tag}")
    return tag, project["url"].format(tag=tag, major=version.split(".")[0])


def checksum(text, filename):
    fields = text.split()
    if (len(fields) not in (1, 2) or not re.fullmatch(r"[0-9a-fA-F]{64}", fields[0])
            or (len(fields) == 2 and fields[1].lstrip("*") != filename)):
        raise ValueError(f"Invalid upstream checksum for {filename}")
    return fields[0].lower()


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def get_file(url, path):
    if not path.exists():
        print(f"Downloading {url}", flush=True)
        fetch(url, path)


def verify_source(name, entry, directory):
    project = PROJECTS[name]
    tag, url = source_identity(name, entry["version"])
    if entry["tag"] != tag or entry["url"] != url:
        raise ValueError(f"Unexpected source identity for {name}")
    archive = directory / (tag + ".tar.gz")
    digest = archive.with_suffix(".gz.sha256")
    signature = archive.with_suffix(".gz.asc")
    keys = directory / f"{name}-keys.asc"
    for link, path in ((url + ".sha256", digest), (url, archive),
                       (url + ".asc", signature), (project["keys"], keys)):
        get_file(link, path)
    official = checksum(digest.read_text(), archive.name)
    if official != entry.get("sha256", official) or sha256(archive) != official:
        raise ValueError(f"SHA-256 mismatch: {archive.name}")
    with tempfile.TemporaryDirectory(prefix="altasci-gpg-") as home:
        gpg = ["gpg", "--no-options", "--batch", "--no-auto-key-retrieve", "--homedir", home]
        subprocess.run([*gpg, "--import", keys], check=True, capture_output=True)
        result = subprocess.run([*gpg, "--status-fd", "1", "--verify", signature, archive],
                                capture_output=True, text=True, encoding="utf-8", errors="replace")
        signatures = [line.split() for line in result.stdout.splitlines()
                      if line.startswith("[GNUPG:] VALIDSIG ")]
        allowed = project["signers"]
        if "signer" in entry:
            allowed = allowed & {entry["signer"]}
        if result.returncode or len(signatures) != 1 or signatures[0][-1] not in allowed:
            raise ValueError(f"Untrusted signature for {archive.name}:\n{result.stderr}")
        signer = signatures[0][-1]
    print(f"Verified {archive.name} SHA-256 {official} and OpenPGP {signer}", flush=True)
    return {**entry, "sha256": official, "signer": signer}


def latest_version(name):
    project = PROJECTS[name]
    page = fetch(project["index"])
    if name == "stunnel":
        start = page.index("Latest Version")
        page = page[start:page.index("Convenience Links", start)]
    versions = re.findall(r'href="[^"<>]*?/' + project["pattern"] + r'"', page)
    if not versions:
        raise ValueError(f"No stable version found on {project['index']}")
    return max(versions, key=lambda version: tuple(map(int, version.split("."))))


def upstream_commit(name, tag):
    repo = PROJECTS[name]["repo"]
    ref = f"refs/tags/{tag}"
    output = subprocess.check_output([
        "git", "ls-remote", "--exit-code", "--tags", f"https://github.com/{repo}.git",
        ref, ref + "^{}",
    ], text=True)
    commits = dict(line.split()[::-1] for line in output.splitlines())
    commit = commits.get(ref + "^{}", commits.get(ref))
    if not commit or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"Invalid upstream commit for {tag}")
    return commit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    resolve = subparsers.add_parser("resolve")
    discover = subparsers.add_parser("discover")
    for command in (resolve, discover):
        command.add_argument("--locked", action="store_true")
        for name in PROJECTS:
            command.add_argument(f"--{name}")
    verify = subparsers.add_parser("verify")
    for command in (resolve, verify):
        command.add_argument("--manifest", type=Path, required=True)
        command.add_argument("--sources", type=Path, required=True)
    args = parser.parse_args()
    if args.command != "discover":
        args.sources.mkdir(parents=True, exist_ok=True)
    if args.command == "verify":
        lock = json.loads(args.manifest.read_text())
        for name in PROJECTS:
            for field in ("sha256", "signer", "commit"):
                if field not in lock[name]:
                    raise ValueError(f"Missing {name}.{field}")
            verify_source(name, lock[name], args.sources)
        return
    pinned = json.loads((ROOT / "versions.json").read_text())
    versions = {name: getattr(args, name) or (pinned[name]["version"] if args.locked else latest_version(name))
                for name in PROJECTS}
    for name, version in versions.items():
        source_identity(name, version)
    if args.command == "discover":
        print(*versions.values(), sep="\n")
        return
    lock = {}
    for name, version in versions.items():
        if version == pinned[name]["version"]:
            entry = pinned[name]
        else:
            tag, url = source_identity(name, version)
            entry = {"version": version, "tag": tag, "url": url, "commit": upstream_commit(name, tag)}
        lock[name] = verify_source(name, entry, args.sources)
    args.manifest.write_text(json.dumps(lock, indent=2) + "\n")


if __name__ == "__main__":
    main()
