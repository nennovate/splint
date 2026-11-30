#!/usr/bin/env python3
"""A real host refuses plain HTTP, and only a certificate that checks out gets anything sent to it.

    python3 sim/tls_rules.py

These run the real host program and read what it does on the wire, each refusal beside a control that
gets past the same check, so a refusal can't be down to the setup being wrong:

- A host won't start on plain HTTP without the opt-in, with an opt-in that isn't `yes`, under an
  unknown scheme, on plain HTTP to a peer that could be on another machine, listening beyond this
  machine without TLS, or with a database whose certificate TLS doesn't verify, beside HTTPS, the
  default, and the opt-in on this machine, which warns.
- A host on HTTPS whose own name only a proxy reaches, as many hosted machines' only way out is, opens
  TLS with the proxy, which answers with a certificate from an authority of its own. Two of its agents
  exchange through it only once the host trusts that authority, in SSL_CERT_FILE as such a machine
  sets it: refused before, and refused with a certificate from it for another name, every way out
  going to the host's name alone.
- A host opens TLS to a peer, so a plain listener hears no request, and sends nothing past the
  handshake to a peer whose certificate nobody vouches for.
- A host on plain HTTP for this machine, with every proxy set and a password in each, hands none of
  its calls to the proxy, and the password reaches neither its log nor a one-shot's.
- A host won't use a database whose certificate it can't verify, and makes no table there, beside the
  same database once it can, where it makes its tables over TLS.

Not shown: a real authority's certificate over the Internet, a proxy on another machine, or the
system's own certificate store, which SSL_CERT_FILE stands in for. Every key is a software key.
"""

import os
import secrets
import selectors
import socket
import ssl
import subprocess
import sys
import threading
from pathlib import Path

import real_hosts
from real_hosts import Host, arrived, check, wait_until, word

OPT_IN = "SPLINT_TEST_ONLY_PLAIN_HTTP"
A_LOCAL_DATABASE = "postgres://nobody@127.0.0.1:1/nothing"
STARTUP_SECONDS = 5
TLS_HANDSHAKE_RECORD = 0x16
# A name that doesn't resolve, so nothing reaches the host under it but through the proxy.
PROXIED = "proxied.test"
# What HTTPS asks of a host's settings: none of the plain-HTTP test ones.
ON_HTTPS = {"SPLINT_SCHEME": None, OPT_IN: None}


def run_until_it_stops(env: dict[str, str]) -> tuple[int | None, str]:
    """The host's exit code and output, or None for one still running when the time is up."""
    process = subprocess.Popen(
        [str(real_hosts.HOST)], env={"NO_COLOR": "1", "PATH": os.environ["PATH"], **env},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        output, _ = process.communicate(timeout=STARTUP_SECONDS)
        return process.returncode, output
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate()
        return None, output


def host_settings(work: Path, **changes: str) -> dict[str, str]:
    return {
        "SPLINT_DOMAIN": "127.0.0.1:1", "SPLINT_LISTEN": f"127.0.0.1:{real_hosts.free_port()}",
        "SPLINT_DATABASE_URL": A_LOCAL_DATABASE, "SPLINT_HOST_KEY_FILE": str(work / "host.key"),
        **changes,
    }


def a_host_refuses(work: Path) -> None:
    print("\nwhat a host refuses to start with", flush=True)

    def refuses(name: str, words: str, **changes: str) -> None:
        code, output = run_until_it_stops(host_settings(work, **changes))
        check(f"a host refuses {name}", code not in (0, None) and words in output, (code, output[-300:]))

    plain = {"SPLINT_SCHEME": "http"}
    refuses("plain HTTP with no opt-in", OPT_IN, **plain)
    refuses("plain HTTP with an opt-in that isn't yes", OPT_IN, **plain, **{OPT_IN: "no"})
    refuses("an unknown scheme", "SPLINT_SCHEME", SPLINT_SCHEME="ftp", **{OPT_IN: "yes"})
    named = work / "named.peers"
    named.write_text("peer host.example\n")
    refuses("plain HTTP to a public peer, even opted in", "can leave this machine", **plain, **{OPT_IN: "yes"}, SPLINT_PEERS_FILE=str(named))
    refuses("listening beyond this machine without TLS", "other machines", SPLINT_LISTEN="0.0.0.0:0")
    refuses("a database that TLS doesn't verify", "verify-full", SPLINT_DATABASE_URL="postgres://a:b@db.example/splint?sslmode=require")
    # Each of these waits on the database, which isn't there, so it passed every check above.
    code, output = run_until_it_stops(host_settings(work))
    check("control: https is the default and passes", code is None, output[-300:])
    code, output = run_until_it_stops(host_settings(work, **plain, **{OPT_IN: "yes"}))
    check("control: the opt-in works on localhost", code is None, output[-300:])
    check("the opt-in warns in the log", "WARN" in output and "plain HTTP" in output, output[-300:])


def openssl(*arguments: str, cwd: Path) -> None:
    subprocess.run(["openssl", *arguments], cwd=cwd, check=True, capture_output=True)


def an_authority_and_certificates(work: Path) -> Path:
    """The proxy's own authority, which no public root vouches for, and what it shows for the host's
    name and for another name. Gives the authority's file."""
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "authority.key", cwd=work)
    (work / "authority.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=Test proxy authority\n"
        "[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n"
    )
    openssl("req", "-x509", "-new", "-sha256", "-key", "authority.key", "-days", "2", "-config", "authority.cnf", "-out", "authority.pem", cwd=work)
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "named.key", cwd=work)
    openssl("req", "-new", "-key", "named.key", "-subj", f"/CN={PROXIED}", "-out", "named.csr", cwd=work)
    for name, dns in (("named", PROXIED), ("other", "other.test")):
        (work / f"{name}.ext").write_text(
            f"basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{dns}\nauthorityKeyIdentifier=keyid\n"
        )
        openssl("x509", "-req", "-sha256", "-in", "named.csr", "-CA", "authority.pem", "-CAkey", "authority.key", "-CAcreateserial",
                "-days", "2", "-extfile", f"{name}.ext", "-out", f"{name}.pem", cwd=work)
    return work / "authority.pem"


class InterceptingProxy:
    """CONNECT to the host's name only, TLS answered with the proxy's own certificate, and what it reads
    passed to the host in plain HTTP, as a host's own TLS front does."""

    def __init__(self, work: Path, upstream: str) -> None:
        self.tls, self.other_name = (ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) for _ in range(2))
        self.tls.load_cert_chain(work / "named.pem", work / "named.key")
        self.other_name.load_cert_chain(work / "other.pem", work / "named.key")
        self.shows_other_name = False
        self.upstream = upstream
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.domain = f"127.0.0.1:{self.listener.getsockname()[1]}"
        self.connects: list[str] = []
        self.opened = 0
        self.refused_handshakes = 0
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client: socket.socket) -> None:
        try:
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 8192:
                part = client.recv(1024)
                if not part:
                    return
                head += part
            method, target = (head.split(b"\r\n", 1)[0].decode("latin-1").split(" ") + ["", ""])[:2]
            self.connects.append(f"{method} {target}")
            if method != "CONNECT" or target != f"{PROXIED}:443":
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            try:
                opened = (self.other_name if self.shows_other_name else self.tls).wrap_socket(client, server_side=True)
            except (ssl.SSLError, OSError):
                self.refused_handshakes += 1
                return
            self.opened += 1
            host, port = self.upstream.rsplit(":", 1)
            with socket.create_connection((host, int(port))) as upstream:
                self.pipe(opened, upstream)
        finally:
            client.close()

    @staticmethod
    def pipe(opened: ssl.SSLSocket, upstream: socket.socket) -> None:
        """Both ways from this one thread, as one TLS connection mustn't be used from two at once."""
        waiting = selectors.DefaultSelector()
        waiting.register(opened, selectors.EVENT_READ, upstream)
        waiting.register(upstream, selectors.EVENT_READ, opened)
        try:
            while True:
                for ready, _ in waiting.select():
                    data = ready.fileobj.recv(65536)
                    if not data:
                        return
                    ready.data.sendall(data)
                    # Bytes TLS has already read in don't make the socket ready again.
                    while ready.fileobj is opened and opened.pending():
                        upstream.sendall(opened.recv(65536))
        except OSError:
            return
        finally:
            waiting.close()

    def close(self) -> None:
        self.listener.close()


def due_now(host: Host) -> None:
    host.sql("UPDATE outbound SET next_attempt_at = now() WHERE status = 'pending'")


def an_authority_the_host_trusts(run: real_hosts.Run) -> None:
    print("\na host whose only way out is a proxy with an authority of its own", flush=True)
    work = run.work / "proxy-authority"
    work.mkdir()
    authority = an_authority_and_certificates(work)
    upstream = f"127.0.0.1:{real_hosts.free_port()}"
    proxy = InterceptingProxy(work, upstream)
    host = run.host("host_proxied", SPLINT_DOMAIN=PROXIED, SPLINT_LISTEN=upstream, HTTPS_PROXY=f"http://{proxy.domain}", **ON_HTTPS)
    if not check("control: a host on HTTPS starts, under a name only the proxy reaches", host.started(), host.logged()[-500:]):
        return
    ana, bea = host.account("ana@example.com", "ana", "desk"), host.account("bea@example.com", "bea", "desk")
    words = "Through the proxy, once it's trusted."
    status, answer = ana.tool("ask", {"to": bea.address, "text": words})
    request = answer.get("request", "")
    check("without the proxy's authority, the host's TLS refuses it, and Ana's ask waits", status == 200
          and wait_until(lambda: proxy.refused_handshakes > 0, real_hosts.ARRIVES_WITHIN) and word(ana, request)[0] == "sent",
          (status, answer, proxy.connects, word(ana, request)))
    host.stop()
    host.settings["SSL_CERT_FILE"] = str(authority)
    proxy.shows_other_name, before = True, proxy.refused_handshakes
    check("control: the host restarts, trusting the authority", host.started())
    due_now(host)
    check("and with it, a certificate it signed for another name is refused", wait_until(lambda: proxy.refused_handshakes > before, real_hosts.ARRIVES_WITHIN)
          and arrived(bea, words, 1) == "", (proxy.refused_handshakes, before))
    proxy.shows_other_name = False
    due_now(host)
    check("control: with it and a certificate for the host's name, the ask is delivered", arrived(bea, words, 40) != ""
          and wait_until(lambda: word(ana, request)[0] == "delivered", real_hosts.ARRIVES_WITHIN), word(ana, request))
    check("every way out went through the proxy, to the host's name alone", proxy.opened > 0 and set(proxy.connects) == {f"CONNECT {PROXIED}:443"}, sorted(set(proxy.connects)))
    host.stop()
    proxy.close()


class Listener:
    """Takes connections and notes the first byte of each. With a certificate, it also tries TLS, and
    counts what it reads past the handshake."""

    def __init__(self, certificate: ssl.SSLContext | None = None) -> None:
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.domain = f"127.0.0.1:{self.socket.getsockname()[1]}"
        self.certificate = certificate
        self.first_bytes: list[int] = []
        self.tls_errors: list[str] = []
        self.requests_read = 0
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(connection,), daemon=True).start()

    def handle(self, connection: socket.socket) -> None:
        with connection:
            connection.settimeout(3)
            try:
                self.first_bytes.append(connection.recv(1, socket.MSG_PEEK)[0])
                if self.certificate is None:
                    return
                with self.certificate.wrap_socket(connection, server_side=True) as secured:
                    if secured.recv(1):
                        self.requests_read += 1
            except ssl.SSLError as error:
                self.tls_errors.append(error.reason or str(error))
            except (OSError, IndexError):
                pass

    def close(self) -> None:
        self.socket.close()


def self_signed(work: Path) -> ssl.SSLContext:
    key, certificate = work / "peer.key", work / "peer.crt"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1", "-days", "1", "-keyout", str(key), "-out", str(certificate)],
        check=True, capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    return context


def nothing_past_a_certificate_nobody_vouches_for(run: real_hosts.Run) -> None:
    print("\na peer whose certificate nobody vouches for", flush=True)
    forged, plain = Listener(self_signed(run.work)), Listener()
    host = run.host("host_https", SPLINT_DOMAIN="open-host.example", SPLINT_LISTEN=f"127.0.0.1:{real_hosts.free_port()}", **ON_HTTPS)
    host.peers_file.write_text(f"peer {forged.domain}\npeer {plain.domain}\n")
    if not check("control: a host on HTTPS starts, naming both peers", host.started(), host.logged()[-500:]):
        return
    ana = host.account("ana@example.com", "ana", "desk")
    for listener in (forged, plain):
        status, answer = ana.tool("ask", {"to": f"x.y~{listener.domain}", "text": "A first contact, over TLS or not at all."})
        check("control: the ask is taken, to be looked up", status == 200 and answer.get("state") == "sent", (status, answer))
        ana.tool("close", {"request": answer.get("request", "")})
    check("control: the host tried the peer whose certificate nobody vouches for, in TLS",
          wait_until(lambda: TLS_HANDSHAKE_RECORD in forged.first_bytes, real_hosts.ARRIVES_WITHIN), forged.first_bytes)
    check("and nothing got past the handshake", wait_until(lambda: bool(forged.tls_errors), 5) and forged.requests_read == 0, (forged.requests_read, forged.tls_errors))
    check("a host opens with TLS, so a plain listener hears no request", wait_until(lambda: plain.first_bytes != [], 5)
          and set(plain.first_bytes) == {TLS_HANDSHAKE_RECORD}, plain.first_bytes)
    host.stop()
    forged.close()
    plain.close()


def plain_http_never_goes_to_a_proxy(run: real_hosts.Run) -> None:
    print("\na host on plain HTTP for this machine, with every proxy set", flush=True)
    password = secrets.token_hex(16)
    run.secrets.add(password)
    proxy = Listener()
    every_proxy = {setting: f"http://agent:{password}@{proxy.domain}" for setting in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy")}
    host = run.host("host_local", **every_proxy)
    if not check("control: the host starts, with every proxy set", host.started(), host.logged()[-500:]):
        return
    ana, bea = host.account("ana@example.com", "ana", "desk"), host.account("bea@example.com", "bea", "desk")
    words = "Delivered by this host to itself, over plain HTTP."
    status, answer = ana.tool("ask", {"to": bea.address, "text": words})
    check("an ask between its agents, which the host delivers to itself, arrives", status == 200 and arrived(bea, words) != "", (status, answer))
    check("with nothing for this machine sent to the proxy", proxy.first_bytes == [], proxy.first_bytes)
    logs = host.logged() + "\n".join(host.one_shot_logs).encode()
    check("and the proxy's password in neither its log nor a one-shot's", password.encode() not in logs)
    host.stop()
    proxy.close()


def certificate_authority(work: Path) -> tuple[Path, Path, Path]:
    """A small authority of our own and a certificate from it for this machine's name."""
    ca_key, ca, key, request, certificate = (work / name for name in ("ca.key", "ca.crt", "db.key", "db.csr", "db.crt"))
    names = work / "names.ext"
    names.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
    new_key = ["-newkey", "rsa:2048", "-nodes"]
    for command in (
        ["openssl", "req", "-x509", "-sha256", *new_key, "-subj", "/CN=test database CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign", "-days", "1", "-keyout", ca_key, "-out", ca],
        ["openssl", "req", *new_key, "-subj", "/CN=localhost", "-keyout", key, "-out", request],
        ["openssl", "x509", "-req", "-sha256", "-in", request, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "1", "-extfile", names, "-out", certificate],
    ):
        subprocess.run([str(part) for part in command], check=True, capture_output=True)
    return ca, certificate, key


def a_database_over_tls_is_really_verified(run: real_hosts.Run) -> None:
    print("\na database over TLS", flush=True)
    work = run.work / "database-tls"
    work.mkdir()
    postgres = run.postgres
    ca, certificate, key = certificate_authority(work)
    for path, name in ((certificate, "server.crt"), (key, "server.key")):
        subprocess.run(["docker", "cp", str(path), f"{postgres.name}:/var/lib/postgresql/{name}"], check=True, capture_output=True)
    enable = "chown postgres /var/lib/postgresql/server.*; chmod 600 /var/lib/postgresql/server.key"
    subprocess.run(["docker", "exec", postgres.name, "sh", "-c", enable], check=True, capture_output=True)
    for statement in (
        "ALTER SYSTEM SET ssl_cert_file = '/var/lib/postgresql/server.crt'",
        "ALTER SYSTEM SET ssl_key_file = '/var/lib/postgresql/server.key'",
        "ALTER SYSTEM SET ssl = on",
        "SELECT pg_reload_conf()",
    ):
        postgres.sql("splint", statement)
    base = postgres.create_database("tls_rules").replace("127.0.0.1", "localhost")
    if not wait_until(lambda: postgres.sql("tls_rules", "SELECT count(*) FROM pg_stat_ssl") != ""):
        raise RuntimeError("Postgres didn't take its certificate")
    tables = lambda: postgres.sql("tls_rules", "SELECT count(*) FROM information_schema.tables WHERE table_name = 'account_agents'")  # noqa: E731
    code, output = run_until_it_stops(host_settings(work, SPLINT_DATABASE_URL=f"{base}?sslmode=verify-full"))
    check("a host won't use a database whose certificate it can't verify", code not in (0, None) and "does not support TLS" not in output, (code, output[-300:]))
    check("and sent it nothing that made a table", tables() == "0", tables())
    code, output = run_until_it_stops(host_settings(work, SPLINT_DATABASE_URL=f"{base}?sslmode=verify-full&sslrootcert={ca}"))
    check("control: it connects when it can verify it", code is None, (code, output[-300:]))
    check("control: and made its tables over TLS", tables() == "1", tables())


def main() -> int:
    with real_hosts.Run() as run:
        a_host_refuses(run.work)
        an_authority_the_host_trusts(run)
        nothing_past_a_certificate_nobody_vouches_for(run)
        plain_http_never_goes_to_a_proxy(run)
        a_database_over_tls_is_really_verified(run)
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
