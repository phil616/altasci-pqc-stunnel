# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the shipped stunnel binary against a disposable ML-DSA PKI."""

import argparse
import hashlib
import json
import os
import re
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path


HOST = "127.0.0.1"
SERVER_NAME = "server.pqc.example"
CLIENT_NAME = "client.pqc.example"
CIPHER = "TLS_AES_256_GCM_SHA384"
GROUP = "MLKEM1024"
SIGNATURE = "mldsa87"
REQUEST = b"altasci-pqc-request\n"
BANNER = b"altasci-pqc-banner\n"
REPLY = REQUEST.rstrip()[::-1] + b"\n"
CONFIGS = Path(__file__).resolve().parents[1] / "configs"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def expect(text, *patterns):
    for pattern in patterns:
        check(re.search(pattern, text, flags=re.IGNORECASE | re.MULTILINE),
              f"Missing {pattern!r} in log:\n{text[-6500:]}")


def free_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def connect(port):
    return socket.create_connection((HOST, port), timeout=8)


def handshake_trace(trace):
    text = trace.read_text(errors="replace")
    signatures = re.findall(r"CertificateVerify, Length=\d+\s+Signature Algorithm:\s*([^\r\n]+)", text)
    check(len(signatures) == 2 and all(SIGNATURE in item.lower() for item in signatures),
          f"Expected both CertificateVerify messages to use {SIGNATURE}: {signatures}")
    expect(text, GROUP, CIPHER)


class EchoHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(8)
        self.wfile.write(BANNER)
        if self.rfile.readline(4096) == REQUEST:
            self.wfile.write(REPLY)


class Suite:
    def __init__(self, args, pki):
        self.openssl = args.openssl.resolve()
        self.stunnel = args.stunnel.resolve()
        self.lock = json.loads(args.manifest.read_text())
        self.logs = args.logs.resolve()
        self.pki = pki
        (pki / "openssl.cnf").write_text("# Use the built-in OpenSSL default provider.\n")
        self.env = {**os.environ, "OPENSSL_CONF": str(pki / "openssl.cnf"),
                    "OPENSSL_MODULES": str(pki / "no-external-modules")}
        self.results = []

    def record(self, name):
        print(f"PASS {name}", flush=True)
        self.results.append(name)

    def command(self, executable, name, args, data=None, success=True):
        result = subprocess.run([executable, *args], cwd=self.pki, env=self.env,
                                input=data, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=30)
        self.logs.joinpath(name + ".log").write_bytes(result.stdout)
        text = result.stdout.decode(errors="replace")
        if success:
            check(result.returncode == 0, f"{name} returned {result.returncode}:\n{text[-6500:]}")
        return result.returncode, text

    def openssl_cmd(self, name, *args, data=None, success=True):
        return self.command(self.openssl, name, args, data, success)

    @contextmanager
    def process(self, executable, name, args, ready):
        output = self.logs / (name + ".log")
        with output.open("wb") as handle:
            with subprocess.Popen([executable, *args], cwd=self.pki, env=self.env,
                                  stdin=subprocess.DEVNULL, stdout=handle,
                                  stderr=subprocess.STDOUT) as process:
                try:
                    deadline = time.monotonic() + 12
                    while time.monotonic() < deadline and process.poll() is None:
                        if re.search(ready, output.read_text(errors="replace"), re.MULTILINE):
                            break
                        time.sleep(0.05)
                    else:
                        raise RuntimeError(f"{name} failed to start:\n{output.read_text(errors='replace')[-6500:]}")
                    yield output
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)

    def make_pki(self):
        for name, subject, issuer, extension in (
            ("root", "AltasCI Test Root", None, "root"),
            ("issuing", "AltasCI Test Issuing CA", "root", "issuing"),
            ("server", SERVER_NAME, "issuing", "server"),
            ("client", CLIENT_NAME, "issuing", "client"),
            ("other-client", "other.pqc.example", "issuing", "other-client"),
            ("rogue-root", "AltasCI Untrusted Root", None, "root"),
            ("rogue-client", CLIENT_NAME, "rogue-root", "client"),
            ("mixed-issuing", "AltasCI Mixed Test Issuing CA", "root", "issuing"),
            ("mixed-client", CLIENT_NAME, "mixed-issuing", "client"),
        ):
            algorithm = "ML-DSA-65" if name == "mixed-issuing" else "ML-DSA-87"
            self.openssl_cmd(name + "-key", "genpkey", "-algorithm", algorithm, "-out", f"{name}.key")
            if issuer is None:
                self.openssl_cmd(name + "-cert", "req", "-new", "-x509", "-days", "2",
                                 "-key", f"{name}.key", "-subj", f"/CN={subject}",
                                 "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                                 "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                                 "-addext", "subjectKeyIdentifier=hash", "-out", f"{name}.pem")
            else:
                if extension == "issuing":
                    extensions = ("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                                  "keyUsage=critical,keyCertSign,cRLSign\n")
                else:
                    purpose = "serverAuth" if extension == "server" else "clientAuth"
                    extensions = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                  f"extendedKeyUsage={purpose}\nsubjectAltName=DNS:{subject}\n")
                ext = self.pki / f"{name}.ext"
                ext.write_text(extensions + "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
                self.openssl_cmd(name + "-csr", "req", "-new", "-key", f"{name}.key",
                                 "-subj", f"/CN={subject}", "-out", f"{name}.csr")
                self.openssl_cmd(name + "-cert", "x509", "-req", "-days", "2", "-in", f"{name}.csr",
                                 "-CA", f"{issuer}.pem", "-CAkey", f"{issuer}.key", "-CAcreateserial",
                                 "-extfile", ext, "-out", f"{name}.pem")
                if issuer == "issuing":
                    chain = self.pki / f"{name}-chain.pem"
                    chain.write_bytes((self.pki / f"{name}.pem").read_bytes()
                                      + (self.pki / "issuing.pem").read_bytes())
            _, cert = self.openssl_cmd(name + "-certificate-details", "x509", "-in", f"{name}.pem", "-noout", "-text")
            signing_algorithm = "ML-DSA-65" if issuer == "mixed-issuing" else "ML-DSA-87"
            expect(cert, f"Signature Algorithm: {signing_algorithm}", f"Public Key Algorithm: {algorithm}")
        for name, host, purpose, root, extra in (
            ("server", SERVER_NAME, "sslserver", "root", ["-untrusted", "issuing.pem"]),
            ("client", CLIENT_NAME, "sslclient", "root", ["-untrusted", "issuing.pem"]),
            ("other-client", "other.pqc.example", "sslclient", "root", ["-untrusted", "issuing.pem"]),
            ("rogue-client", CLIENT_NAME, "sslclient", "rogue-root", []),
            ("mixed-client", CLIENT_NAME, "sslclient", "root", ["-untrusted", "mixed-issuing.pem"]),
        ):
            _, output = self.openssl_cmd(name + "-chain", "verify", "-x509_strict", "-check_ss_sig",
                        "-show_chain", "-purpose", purpose, "-verify_hostname", host,
                        "-CAfile", f"{root}.pem", *extra, f"{name}.pem")
            expect(output, r": OK", r"depth=0:", r"depth=1:")
            if extra:
                expect(output, r"depth=2:")
        self.record("ML-DSA-87 keys, certificate signatures, complete chains, purposes and DNS identities")

    @contextmanager
    def tunnel(self, name, role, accept, remote, profile="cnsa2", changes=None):
        config = (CONFIGS / f"{profile}-{role}.conf").read_text()
        config = config.replace("debug = info", "debug = debug")
        for key, value in {"accept": f"{HOST}:{accept}", "connect": f"{HOST}:{remote}",
                           **(changes or {})}.items():
            config, count = re.subn(rf"^{key} = .*?$", f"{key} = {value}", config, flags=re.MULTILINE)
            check(count == 1, f"Expected to replace one {key} setting")
        config = re.sub(r"^(cert|key|CAfile) = (.+)$",
                        lambda match: f"{match[1]} = {(self.pki / match[2]).as_posix()}",
                        config, flags=re.MULTILINE)
        if os.name != "nt":
            config = "pid =\nsyslog = no\n" + config
        filename = self.pki / (name + ".conf")
        filename.write_text(config)
        with self.process(self.stunnel, name, [filename], rf"bound to 127\.0\.0\.1:{accept}\b") as log:
            expect(log.read_text(errors="replace"), "Private key check succeeded", "Configuration successful")
            yield log

    def probe(self, name, port, *, group=GROUP, sig=SIGNATURE, cipher=CIPHER,
              protocol="-tls1_3", cert="client", success=True, require_trace=False):
        args = ["s_client", "-connect", f"{HOST}:{port}", "-servername", SERVER_NAME,
                "-CAfile", "root.pem", "-verify_return_error", "-verify_hostname", SERVER_NAME,
                "-ign_eof", protocol, "-groups", group, "-sigalgs", sig, "-ciphersuites", cipher]
        if cert is not None:
            args += ["-cert", f"{cert}.pem", "-key", f"{cert}.key"]
            if cert == "mixed-client":
                args += ["-cert_chain", "mixed-issuing.pem"]
            elif cert != "rogue-client":
                args += ["-cert_chain", "issuing.pem"]
        trace = self.logs / (name + "-trace.log")
        if require_trace:
            args += ["-trace", "-msgfile", trace]
        status, output = self.openssl_cmd(name, *args, data=REQUEST, success=success)
        if success:
            expect(output, r"Verify return code: 0 \(ok\)", re.escape(BANNER.decode().strip()),
                   re.escape(REPLY.decode().strip()), cipher, group)
            if require_trace:
                handshake_trace(trace)
        else:
            check(status != 0 and BANNER.decode().strip() not in output
                  and REPLY.decode().strip() not in output, f"{name}: endpoint accepted test traffic")
            # A rejected peer can report an alert or a socket error if the server resets the connection.
            expect(output, r"alert|(?:read|write):errno=(?:32|104|1005[34])\b")
        return output

    def verify_negatives(self, port, server_log):
        for name, args, diagnostic in (
            ("missing-client-certificate", {"cert": None}, r"peer did not return a certificate"),
            ("untrusted-client-certificate", {"cert": "rogue-client"}, r"unable to get local issuer certificate|self.signed certificate"),
            ("unauthorized-client-identity", {"cert": "other-client"}, r"CERT: Subject checks failed"),
            ("mixed-certificate-chain", {"cert": "mixed-client"}, r"CERT: ML-DSA-87 key and signature required at depth=[01]"),
            ("tls12", {"protocol": "-tls1_2", "group": "X25519", "sig": "ed25519"}, r"unsupported protocol"),
            ("traditional-key-exchange", {"group": "X25519"}, r"no suitable key share|no shared groups"),
            ("hybrid-key-exchange", {"group": "X25519MLKEM768"}, r"no suitable key share|no shared groups"),
            ("other-signature-algorithm", {"sig": "mldsa65"}, r"no suitable signature algorithm|no shared signature algorithms"),
            ("other-ciphersuite", {"cipher": "TLS_AES_128_GCM_SHA256"}, r"no shared cipher"),
        ):
            offset = server_log.stat().st_size
            self.probe(name, port, **args, success=False)
            expect(server_log.read_bytes()[offset:].decode(errors="replace"), diagnostic)
            self.record(f"Policy rejects {name}")
        self.probe("post-rejection-liveness", port)

    def exercise(self):
        _, version = self.command(self.stunnel, "stunnel-version", ["-version"])
        expect(version, re.escape("stunnel " + self.lock["stunnel"]["version"]),
               re.escape("OpenSSL " + self.lock["openssl"]["version"]))
        _, ssl_version = self.openssl_cmd("openssl-version", "version", "-a")
        expect(ssl_version, re.escape("OpenSSL " + self.lock["openssl"]["version"]))
        _, groups = self.openssl_cmd("tls13-groups", "list", "-tls-groups", "-tls1_3")
        expect(groups, r"\bMLKEM512\b", r"\bMLKEM768\b", r"\bMLKEM1024\b",
               r"\bX25519MLKEM768\b", r"\bSecP384r1MLKEM1024\b")
        _, signatures = self.openssl_cmd("signature-implementations", "list", "-signature-algorithms")
        expect(signatures, r"\bML-DSA-44\b", r"\bML-DSA-65\b", r"\bML-DSA-87\b")
        self.record("Pinned binary versions and OpenSSL algorithm availability")
        self.make_pki()

        with socketserver.TCPServer((HOST, 0), EchoHandler) as echo:
            worker = threading.Thread(target=echo.serve_forever, daemon=True)
            worker.start()
            try:
                self.transfer_tests(echo.server_address[1])
            finally:
                echo.shutdown()
                worker.join(timeout=5)
        self.client_interop()

    def transfer_tests(self, echo_port):
        server_port, client_port = free_port(), free_port()
        with self.tunnel("strict-server", "server", server_port, echo_port) as server_log:
            self.probe("strict-openssl-client", server_port, require_trace=True)
            self.record("Pure PQC server handshake and both observed ML-DSA-87 CertificateVerify messages")
            with self.tunnel("strict-client", "client", client_port, server_port) as client_log:
                with connect(client_port) as sock, sock.makefile("rb") as stream:
                    check(stream.readline(4096) == BANNER, "Backend banner did not reach the client")
                    sock.sendall(REQUEST)
                    check(stream.readline(4096) == REPLY, "Application round trip failed")
                for log, peer in ((server_log, CLIENT_NAME), (client_log, SERVER_NAME)):
                    expect(log.read_text(errors="replace"), CIPHER, GROUP,
                           rf'Host name "{re.escape(peer)}" matched', "new session negotiated")
                self.record("stunnel-to-stunnel pure PQC mTLS and bidirectional application traffic")

            with self.tunnel("wrong-server-hostname", "client", client_port, server_port,
                             changes={"checkHost": "mismatch.pqc.example"}) as wrong_log:
                with connect(client_port) as sock:
                    try:
                        received = sock.recv(4096)
                    except ConnectionResetError:
                        received = b""
                    check(not received, "Wrong server identity received application data")
                expect(wrong_log.read_text(errors="replace"), r"CERT: Subject checks failed")
            self.record("Policy rejects a trusted server certificate for the wrong DNS name")
            self.verify_negatives(server_port, server_log)

        with self.tunnel("hybrid-server", "server", server_port, echo_port, profile="hybrid-pqc"):
            for group in ("X25519MLKEM768", "SecP384r1MLKEM1024"):
                self.probe(group, server_port, group=group)
                self.record(f"Hybrid interoperability with {group}")
            with self.tunnel("hybrid-client", "client", client_port, server_port,
                             profile="hybrid-pqc") as log:
                with connect(client_port) as sock, sock.makefile("rb") as stream:
                    check(stream.readline(4096) == BANNER, "Hybrid client did not receive backend data")
                    sock.sendall(REQUEST)
                    check(stream.readline(4096) == REPLY, "Hybrid client round trip failed")
                expect(log.read_text(errors="replace"), "X25519MLKEM768", CIPHER)
            self.record("Hybrid client configuration and application traffic")

        for group in ("MLKEM512", "MLKEM768"):
            with self.tunnel(group + "-server", "server", server_port, echo_port, changes={"curves": group}):
                self.probe(group, server_port, group=group)
            self.record(f"Pure PQC interoperability with {group}")

    def client_interop(self):
        server_port, client_port = free_port(), free_port()
        trace = self.logs / "strict-openssl-server-trace.log"
        args = ["s_server", "-accept", f"{HOST}:{server_port}", "-cert", "server.pem",
                "-key", "server.key", "-cert_chain", "issuing.pem", "-CAfile", "root.pem",
                "-Verify", "2", "-verify_return_error", "-tls1_3", "-groups", GROUP,
                "-sigalgs", SIGNATURE, "-client_sigalgs", SIGNATURE, "-ciphersuites", CIPHER,
                "-num_tickets", "0", "-trace", "-msgfile", trace, "-www"]
        with self.process(self.openssl, "strict-openssl-server", args, r"^ACCEPT"):
            with self.tunnel("strict-client-interop", "client", client_port, server_port) as log:
                with connect(client_port) as sock:
                    sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    with sock.makefile("rb") as stream:
                        expect(stream.read().decode(errors="replace"), r"HTTP/1.0 200 ok", CIPHER)
                expect(log.read_text(errors="replace"), GROUP, CIPHER)
        handshake_trace(trace)
        self.record("Pure PQC client handshake and both observed ML-DSA-87 CertificateVerify messages")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stunnel", type=Path, required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--logs", type=Path, required=True)
    args = parser.parse_args()
    args.logs.mkdir(parents=True, exist_ok=True)
    report = args.logs / "tests.json"
    report.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="altasci-pki-") as temp:
        suite = Suite(args, Path(temp))
        suite.exercise()
        result = {"result": "passed", "checks": suite.results}
        for name in ("stunnel", "openssl"):
            with getattr(args, name).open("rb") as executable:
                result[f"{name}_sha256"] = hashlib.file_digest(executable, "sha256").hexdigest()
        report.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
