"""Exercise Windows process routing using private fixtures and reserved test addresses.

Run with the Windows Packet Filter driver and FlowDesk helper already installed.
--fixture-only checks compilation, pinned TLS, CONNECT, and the echo without the driver.
No client, firewall, adapter, resolver, or system proxy configuration is changed.
"""

import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
PROBE_HOST = "probe.flowdesk.invalid"
BLOCK_HOST = "blocked.flowdesk.invalid"
TARGETS = ("192.0.2.43", "198.51.100.43", "203.0.113.43")
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)

CLIENT_SOURCE = r"""
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

class FlowDeskRouteFixture
{
    static string ReadLine(Stream stream, int limit)
    {
        var text = new StringBuilder();
        while (text.Length < limit) {
            int b = stream.ReadByte();
            if (b < 0) throw new EndOfStreamException();
            if (b == '\n') return text.ToString().TrimEnd('\r');
            text.Append((char)b);
        }
        throw new InvalidDataException();
    }

    static void Write(Stream stream, string value)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(value);
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush();
    }

    static int Main(string[] args)
    {
        // Numeric destination, port, TLS SNI, expected certificate SHA-256, challenge, mode.
        if (args.Length != 6) return 2;
        string stage = "tcp";
        try {
            using (var tcp = new TcpClient(AddressFamily.InterNetwork)) {
                var result = tcp.BeginConnect(IPAddress.Parse(args[0]), int.Parse(args[1]), null, null);
                using (var wait = result.AsyncWaitHandle) {
                    if (!wait.WaitOne(5000)) throw new TimeoutException();
                    tcp.EndConnect(result);
                }
                tcp.ReceiveTimeout = tcp.SendTimeout = 5000;
                tcp.NoDelay = true;
                var stream = tcp.GetStream();
                if (args[5] == "explicit-fixture") {
                    stage = "fixture CONNECT";
                    Write(stream, "CONNECT " + args[2] + ":443 HTTP/1.1\r\nHost: " + args[2] + ":443\r\n\r\n");
                    if (ReadLine(stream, 128) != "HTTP/1.1 200 Connection Established") return 3;
                    if (ReadLine(stream, 128) != "") return 3;
                } else if (args[5] != "plain-socket") return 2;
                stage = "TLS";
                RemoteCertificateValidationCallback check = delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
                    if (cert == null) return false;
                    using (var hash = SHA256.Create()) {
                        string actual = BitConverter.ToString(hash.ComputeHash(cert.GetRawCertData())).Replace("-", "");
                        return string.Equals(actual, args[3], StringComparison.OrdinalIgnoreCase);
                    }
                };
                using (var tls = new SslStream(stream, false, check)) {
                    tls.AuthenticateAsClient(args[2], null, SslProtocols.Tls12, false);
                    stage = "echo";
                    Write(tls, "flowdesk-request " + args[4] + "\n");
                    return ReadLine(tls, 120) == "flowdesk-response " + args[4] ? 0 : 4;
                }
            }
        } catch (Exception exc) {
            Console.Error.WriteLine(stage + ": " + exc.GetType().Name);
            return 10;
        }
    }
}
"""


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(args, folder, timeout=30):
    return subprocess.run(
        [str(arg) for arg in args], cwd=folder, capture_output=True,
        text=True, errors="replace", timeout=timeout, creationflags=HIDDEN,
    )


def fixture_clients(folder):
    dotnet = Path(os.environ["SystemRoot"]) / "Microsoft.NET"
    csc = next((path for folder_name in ("Framework64", "Framework")
                if (path := dotnet / folder_name / "v4.0.30319" / "csc.exe").is_file()), None)
    require(csc, "Windows .NET Framework C# compiler was not found.")
    source = folder / "RouteFixture.cs"
    source.write_text(CLIENT_SOURCE, encoding="utf-8")
    # Unique executable names also keep an unrelated concurrently running fixture out of the rules.
    suffix = secrets.token_hex(5)
    app = folder / f"FlowDeskFixture-{suffix}.exe"
    control = folder / f"FlowDeskControl-{suffix}.exe"
    result = command([csc, "/nologo", "/target:exe", "/optimize+", "/out:" + str(app), source], folder)
    require(result.returncode == 0, "Could not compile the synthetic TCP client: " + result.stdout[:400])
    shutil.copyfile(app, control)
    return app, control


def origin_certificate(folder):
    cert, key = folder / "leaf.pem", folder / "private.pem"
    openssl = shutil.which("openssl")
    git = shutil.which("git")
    if not openssl and git:
        bundled = Path(git).resolve().parents[1] / "usr/bin/openssl.exe"
        if bundled.is_file():
            openssl = str(bundled)
    if openssl:
        config = folder / "cert.conf"
        config.write_text(
            "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
            f"[dn]\nCN={PROBE_HOST}\n[ext]\nsubjectAltName=DNS:{PROBE_HOST}\n"
            "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n", encoding="ascii",
        )
        result = command([openssl, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                          "-days", "1", "-config", config, "-out", cert, "-keyout", key], folder)
    else:
        pwsh = shutil.which("pwsh")
        require(pwsh, "Fixture TLS needs OpenSSL (including Git for Windows) or PowerShell 7.")
        # Generate and export in memory. No Windows trust-store import or persistent key container.
        script = """
$ErrorActionPreference = 'Stop'
$rsa = [Security.Cryptography.RSA]::Create(2048)
try {
  $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=probe.flowdesk.invalid', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
    [Security.Cryptography.RSASignaturePadding]::Pkcs1)
  $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
  $san.AddDnsName('probe.flowdesk.invalid')
  $req.CertificateExtensions.Add($san.Build())
  $now = [DateTimeOffset]::UtcNow
  $cert = $req.CreateSelfSigned($now.AddMinutes(-1), $now.AddHours(1))
  try {
    [IO.File]::WriteAllText((Join-Path (Get-Location) 'leaf.pem'), $cert.ExportCertificatePem())
    [IO.File]::WriteAllText((Join-Path (Get-Location) 'private.pem'), $rsa.ExportPkcs8PrivateKeyPem())
  } finally { $cert.Dispose() }
} finally { $rsa.Dispose() }
"""
        result = command([pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], folder)
    require(result.returncode == 0 and cert.is_file() and key.is_file(), "Generating the ephemeral TLS fixture certificate failed.")
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))).hexdigest()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context, fingerprint


class SinkHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sink = self.server
        try:
            sock = self.request
            sock.settimeout(6)
            header = bytearray()
            while not header.endswith(b"\r\n\r\n"):
                chunk = sock.recv(1)
                if not chunk or len(header) >= 8192:
                    return
                header.extend(chunk)
            fields = bytes(header).split(b"\r\n", 1)[0].decode("ascii").split(" ")
            authority = fields[1] if len(fields) == 3 and fields[0] == "CONNECT" else "<invalid>"
            sink.record("connect", authority)
            if authority != PROBE_HOST + ":443":
                sock.sendall(b"HTTP/1.1 403 No fixture origin\r\n\r\n")
                return
            # The synthetic origin lives on this stream, beyond the CONNECT handshake.
            sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            with sink.tls.wrap_socket(sock, server_side=True) as tunnel:
                expected = b"flowdesk-request " + sink.challenge + b"\n"
                received = bytearray()
                while len(received) < len(expected):
                    chunk = tunnel.recv(len(expected) - len(received))
                    if not chunk:
                        return
                    received.extend(chunk)
                if received == expected:
                    sink.record("challenge", "verified")
                    tunnel.sendall(b"flowdesk-response " + sink.challenge + b"\n")
        except (OSError, UnicodeError):
            return


class FixtureSink(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, tls, challenge):
        self.tls, self.challenge = tls, challenge.encode("ascii")
        self.observations, self.lock = [], threading.Lock()
        tls.set_servername_callback(lambda stream, name, context: self.record("sni", name))
        super().__init__(("127.0.0.1", 0), SinkHandler)

    def record(self, kind, value):
        with self.lock:
            self.observations.append((kind, value))

    def observed(self):
        with self.lock:
            return list(self.observations)


@contextmanager
def serve_origin(tls, challenge):
    with FixtureSink(tls, challenge) as sink:
        thread = threading.Thread(target=sink.serve_forever, kwargs={"poll_interval": .1}, daemon=True)
        thread.start()
        try:
            yield sink
        finally:
            sink.shutdown()
            thread.join(2)


def reserved_target():
    for candidate in TARGETS:
        # WSAEADDRNOTAVAIL means this test address is not assigned to this computer.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((candidate, 0))
            except OSError as error:
                if getattr(error, "winerror", None) != 10049:
                    raise
            else:
                continue
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            try:
                route.connect((candidate, 443))  # Route lookup only. Nothing is sent on UDP.
            except OSError:
                continue
            local = ipaddress.ip_address(route.getsockname()[0])
            if not local.is_loopback and not local.is_unspecified:
                return candidate
    raise RuntimeError("No unassigned TEST-NET IPv4 address with a non-loopback route was found.")


def dial(exe, ip, port, host, fingerprint, challenge, *, explicit=False):
    mode = "explicit-fixture" if explicit else "plain-socket"
    return command([exe, ip, str(port), host, fingerprint, challenge, mode], exe.parent, timeout=13)


def require_echo(sink, start_at, client):
    require(client.returncode == 0, "Pinned TLS echo failed: " + (client.stderr.strip() or str(client.returncode)))
    actual = sink.observed()[start_at:]
    expected = [("connect", PROBE_HOST + ":443"), ("sni", PROBE_HOST), ("challenge", "verified")]
    require(actual == expected, f"The fixture did not receive the exact CONNECT, TLS SNI and echo. Observed {actual!r}")


def require_route_event(router, app, host, action, rule):
    end = time.monotonic() + 6
    while time.monotonic() < end:
        events = router.state().get("events", [])
        if any(
            Path(str(event.get("application", ""))).name.casefold() == app.name.casefold()
            and event.get("host") == host and event.get("port") == 443
            and event.get("action") == action
            and (event.get("rule_id") == rule["id"] or event.get("rule") in (rule["name"], rule["id"]))
            for event in events
        ):
            return
        time.sleep(.15)
    raise RuntimeError(f"No {action} match event for the synthetic {host}:443 connection and its executable.")


def exercise_driver(folder, app, control, sink, fingerprint, challenge):
    sys.path.insert(0, str(ROOT))
    from proxyworkbench.process_routing import ProcessRouting

    target = reserved_target()
    router = ProcessRouting(folder, control_port=0)
    state = router.state()
    require(not state["engine"]["running"], "An engine is already active in the fixture context.")
    require(state["engine"]["available"], state["engine"].get("message", "Install the Windows capture components before testing."))
    proxy = {"id":"fixture-proxy", "name":"Fixture upstream", "type":"http", "host":"127.0.0.1", "port":sink.server_address[1]}
    common = {"enabled":True, "applications":[str(app)], "ports":["443"]}
    rules = [
        dict(common, id="fixture-allow", name="Fixture cloud", hosts=[PROBE_HOST], action="proxy", proxy_id=proxy["id"]),
        dict(common, id="fixture-block", name="Fixture block", hosts=[BLOCK_HOST], action="block"),
    ]
    router.save({"proxies":[proxy], "rules":rules, "default_action":"direct"}, expected=state["profile"])
    try:
        router.start()
        require(router.state()["engine"]["running"], "The fixture routing engine did not enter running state.")
        index = len(sink.observed())
        allowed = dial(app, target, 443, PROBE_HOST, fingerprint, challenge)
        require_echo(sink, index, allowed)
        require_route_event(router, app, PROBE_HOST, "proxy", rules[0])

        index = len(sink.observed())
        denied = dial(app, target, 443, BLOCK_HOST, fingerprint, challenge)
        require(denied.returncode == 10, "The blocked hostname reached the TLS origin or returned an unexpected exit code.")
        require_route_event(router, app, BLOCK_HOST, "block", rules[1])
        require(len(sink.observed()) == index, "The blocked hostname reached the proxy.")

        other = dial(control, target, 443, PROBE_HOST, fingerprint, challenge)
        require(other.returncode == 10, "The executable outside the rule reached the TLS origin or returned an unexpected exit code.")
        require(len(sink.observed()) == index, "A connection from the executable outside the rule reached the proxy.")
        return {"driver_used":True, "synthetic_tls_echo":True, "blocked_same_ip_other_sni":True, "unmatched_executable_skipped":True}
    finally:
        router.stop()
        require(not router.state()["engine"]["running"], "The isolated routing engine is still running after cleanup.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-only", action="store_true", help="only test the loopback CONNECT/TLS fixture without opening a driver")
    args = parser.parse_args()
    require(os.name == "nt", "This acceptance tool requires Windows.")
    with tempfile.TemporaryDirectory(prefix="flowdesk-process-capture-") as temp:
        folder = Path(temp)
        app, control = fixture_clients(folder)
        tls, fingerprint = origin_certificate(folder)
        challenge = secrets.token_hex(16)
        with serve_origin(tls, challenge) as sink:
            check = dial(app, *sink.server_address, PROBE_HOST, fingerprint, challenge, explicit=True)
            require_echo(sink, 0, check)
            if args.fixture_only:
                result = {"driver_used":False, "explicit_loopback_fixture_tls_echo":True}
            else:
                result = exercise_driver(folder, app, control, sink, fingerprint, challenge)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Process-routing acceptance failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
