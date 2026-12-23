# SPDX-License-Identifier: GPL-3.0-or-later
"""Create release packages and provenance from the verified build and test jobs."""

import argparse
import hashlib
import json
import shutil
import subprocess
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from sources import PROJECTS, sha256


TARGETS = {"linux-amd64": ("stunnel", "tar.gz"), "windows-amd64": ("stunnel.exe", "zip")}
OPENSSL_ASSET = "openssl-linux-amd64"
REPO = "https://github.com/phil616/altasci-pqc-stunnel"


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def binary_metadata(path):
    return {"name": path.name, "bytes": path.stat().st_size, "sha256": sha256(path)}


def metadata(target, manifest, work, repo):
    executable = work / "bin" / TARGETS[target][0]
    openssl = executable.with_name("openssl" + executable.suffix)
    head = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "HEAD"],
                          capture_output=True, text=True)
    commit = head.stdout.strip() if head.returncode == 0 else None
    dirty = bool(subprocess.check_output(["git", "-C", repo, "status", "--porcelain"], text=True))
    write_json(work / "build.json", {
        "target": target,
        "project_commit": commit,
        "project_worktree_dirty": dirty,
        "upstream": json.loads(manifest.read_text()),
        "patches": {patch.name: sha256(patch) for patch in sorted((repo / "patches").glob("*.patch"))},
        "binary": binary_metadata(executable),
        "openssl_binary": binary_metadata(openssl),
        "toolchain": (work / "logs/toolchain.txt").read_text().splitlines(),
    })


def upstream_package(name, entry):
    license_expression = {"stunnel": "GPL-2.0-or-later", "openssl": "Apache-2.0"}[name]
    return {
        "SPDXID": f"SPDXRef-{name}",
        "name": name,
        "versionInfo": entry["version"],
        "downloadLocation": entry["url"],
        "checksums": [{"algorithm": "SHA256", "checksumValue": entry["sha256"]}],
        "licenseDeclared": license_expression,
        "licenseConcluded": license_expression,
        "copyrightText": "NOASSERTION",
        "filesAnalyzed": False,
        "sourceInfo": f"Upstream tag {entry['tag']} at {entry['commit']}",
        "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                          "referenceLocator": f"pkg:github/{PROJECTS[name]['repo']}@{entry['tag']}"}],
    }


def sbom(tag, builds):
    packages = []
    relationships = []
    for build in builds:
        target = build["target"]
        identifier = f"SPDXRef-{target}"
        packages.append({
            "SPDXID": identifier,
            "name": f"AltasCI PQC Stunnel ({target})",
            "versionInfo": tag[1:],
            "downloadLocation": f"{REPO}/releases/download/{tag}/stunnel-pqc-{target}.{TARGETS[target][1]}",
            "licenseDeclared": "GPL-3.0-or-later",
            "licenseConcluded": "GPL-3.0-or-later",
            "copyrightText": "NOASSERTION",
            "filesAnalyzed": False,
            "sourceInfo": f"Project commit {build['project_commit']}",
        })
        for kind, related in (("DESCRIBES", identifier), ("GENERATED_FROM", "SPDXRef-stunnel"),
                              ("STATIC_LINK", "SPDXRef-openssl")):
            subject = "SPDXRef-DOCUMENT" if kind == "DESCRIBES" else identifier
            relationships.append({"spdxElementId": subject, "relationshipType": kind,
                                  "relatedSpdxElement": related})
        if target == "linux-amd64":
            packages.extend([
                {
                    "SPDXID": "SPDXRef-openssl-cli",
                    "name": "OpenSSL CLI (linux-amd64)",
                    "versionInfo": build["upstream"]["openssl"]["version"],
                    "downloadLocation": f"{REPO}/releases/download/{tag}/{OPENSSL_ASSET}",
                    "checksums": [{"algorithm": "SHA256", "checksumValue": build["openssl_binary"]["sha256"]}],
                    "licenseDeclared": "Apache-2.0",
                    "licenseConcluded": "NOASSERTION",
                    "copyrightText": "NOASSERTION",
                    "filesAnalyzed": False,
                },
                {
                    "SPDXID": "SPDXRef-musl",
                    "name": "musl libc",
                    "downloadLocation": "NOASSERTION",
                    "licenseDeclared": "MIT",
                    "licenseConcluded": "NOASSERTION",
                    "copyrightText": "NOASSERTION",
                    "filesAnalyzed": False,
                    "sourceInfo": "See the musl source package version in build-manifest.json and the bundled notices.",
                },
            ])
            for subject, kind, related in (
                ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-openssl-cli"),
                ("SPDXRef-openssl-cli", "GENERATED_FROM", "SPDXRef-openssl"),
                ("SPDXRef-openssl-cli", "STATIC_LINK", "SPDXRef-musl"),
            ):
                relationships.append({"spdxElementId": subject, "relationshipType": kind,
                                      "relatedSpdxElement": related})
        if target == "windows-amd64":
            packages.append({
                "SPDXID": "SPDXRef-mingw-runtime",
                "name": "MinGW-w64 CRT and GCC runtime objects",
                "downloadLocation": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "filesAnalyzed": False,
                "sourceInfo": "See the toolchain package versions in build-manifest.json and the bundled notices.",
            })
            relationships.append({"spdxElementId": identifier, "relationshipType": "STATIC_LINK",
                                  "relatedSpdxElement": "SPDXRef-mingw-runtime"})
    packages += [upstream_package(name, entry) for name, entry in builds[0]["upstream"].items()]
    namespace_key = hashlib.sha256(json.dumps(builds, sort_keys=True).encode()).hexdigest()
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"AltasCI PQC Stunnel {tag}",
        "documentNamespace": f"{REPO}/sbom/{tag}/{namespace_key}",
        "creationInfo": {"created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "creators": ["Tool: AltasCI PQC Stunnel release packaging"]},
        "packages": packages, "relationships": relationships,
    }


def platform_package(repo, assets, artifacts, target):
    executable, extension = TARGETS[target]
    filename = f"stunnel-pqc-{target}.{extension}"
    root = assets.parent / f"stunnel-pqc-{target}"
    root.mkdir()
    shutil.copy2(artifacts / "bin" / executable, root)
    if target == "linux-amd64":
        (root / executable).chmod(0o755)
        shutil.copy2(artifacts / "logs/openssl-linkage.txt", root)
    for name in ("README.md", "README.zh-CN.md", "NOTICE.md", "LICENSE"):
        shutil.copy2(repo / name, root)
    shutil.copytree(repo / "configs", root / "configs")
    shutil.copytree(artifacts / "licenses", root / "licenses")
    for source, name in ((artifacts / "build.json", "build-manifest.json"),
                         (artifacts / "logs/tests.json", "test-results.json"),
                         (artifacts / "logs/linkage.txt", "linkage.txt")):
        shutil.copy2(source, root / name)

    if extension == "zip":
        with zipfile.ZipFile(assets / filename, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for file in sorted(root.rglob("*")):
                if file.is_file():
                    archive.write(file, file.relative_to(root.parent))
    else:
        with tarfile.open(assets / filename, "w:gz") as archive:
            archive.add(root, arcname=root.name)
    return filename


def release(repo, shared, inputs, output, tag, run_url, commit):
    output.mkdir(parents=True)
    resolved = json.loads((shared / "versions.json").read_text())
    patches = {patch.name: sha256(patch) for patch in sorted((repo / "patches").glob("*.patch"))}
    builds, tests = [], {}
    notes = [
        f"stunnel **{resolved['stunnel']['version']}** with statically linked "
        f"OpenSSL **{resolved['openssl']['version']}**.",
        "",
        f"Download `{OPENSSL_ASSET}` for the standalone, fully static OpenSSL CLI on Linux x86-64. "
        f"Run `chmod +x {OPENSSL_ASSET}` after downloading. OpenSSL and musl notices are in the source asset.",
        "",
        "Native Linux and Windows tests cover TLS 1.3, MLKEM1024, ML-DSA-87, "
        "TLS_AES_256_GCM_SHA384, mutual authentication, application traffic, and rejection policy.",
        "",
        "| Target | Executable bytes | Archive bytes |",
        "| --- | ---: | ---: |",
    ]
    for target, (executable, _) in TARGETS.items():
        artifacts = inputs / f"build-{target}"
        binary = artifacts / "bin" / executable
        openssl = binary.with_name("openssl" + binary.suffix)
        build = json.loads((artifacts / "build.json").read_text())
        result = json.loads((artifacts / "logs/tests.json").read_text())
        if (build["target"] != target or build["project_commit"] != commit or build["project_worktree_dirty"]
                or build["upstream"] != resolved or build["patches"] != patches
                or build["binary"] != binary_metadata(binary) or result["result"] != "passed"
                or build["openssl_binary"] != binary_metadata(openssl)
                or result["stunnel_sha256"] != build["binary"]["sha256"]
                or result["openssl_sha256"] != build["openssl_binary"]["sha256"]):
            raise ValueError(f"Mismatched build or test provenance for {target}")
        if target == "linux-amd64":
            asset = output / OPENSSL_ASSET
            shutil.copy2(openssl, asset)
            asset.chmod(0o755)
        builds.append(build)
        tests[target] = result
        filename = platform_package(repo, output, artifacts, target)
        notes.append(f"| {target} | {build['binary']['bytes']:,} | {(output / filename).stat().st_size:,} |")

    notes += ["", f"Project commit `{commit}`.", "", f"[GitHub Actions run]({run_url})",
              "", "See SHA256SUMS, build-manifest.json, test-results.json and the SPDX SBOM.",
              "The source archive contains the exact signed upstream sources and the build project."]
    (output.parent / "release-notes.md").write_text("\n".join(notes) + "\n", encoding="utf-8")
    write_json(output / "build-manifest.json", {"release": tag, "builds": builds})
    write_json(output / "test-results.json", tests)
    write_json(output / "sbom.spdx.json", sbom(tag, builds))
    project_source = output.parent / "project-source.tar"
    subprocess.run(["git", "-C", repo, "archive", "--format=tar", "--prefix=project/",
                    f"--output={project_source}", commit], check=True)
    with tarfile.open(output / "stunnel-pqc-source.tar.gz", "w:gz") as archive:
        archive.add(project_source, arcname="project-source.tar")
        archive.add(shared / "versions.json", arcname="versions.json")
        archive.add(shared / "sources", arcname="upstream")
        for target in TARGETS:
            archive.add(inputs / f"build-{target}" / "licenses", arcname=f"licenses/{target}")
    entries = [f"{sha256(path)}  {path.name}\n" for path in sorted(output.iterdir())]
    (output / "SHA256SUMS").write_text("".join(entries), encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    meta = commands.add_parser("metadata")
    meta.add_argument("target", choices=TARGETS)
    for arg in ("manifest", "work", "repo"):
        meta.add_argument(arg, type=Path)
    pack = commands.add_parser("release")
    for arg in ("repo", "shared", "inputs", "output"):
        pack.add_argument(arg, type=Path)
    for arg in ("tag", "run_url", "commit"):
        pack.add_argument(arg)
    args = vars(parser.parse_args())
    command = args.pop("command")
    {"metadata": metadata, "release": release}[command](**args)


if __name__ == "__main__":
    main()
