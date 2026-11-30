#!/usr/bin/env python3
"""An SMTP server on 127.0.0.1 that keeps every email a host hands it, for the sims of email.

It speaks only what a host's SMTP client needs, with no TLS and no login, which a host allows only to
a loopback address. Every email it takes is kept as `Received`, with its envelope. `answer_with()`
gives the next RCPT TO for one address another answer, such as a 4xx a mail server gives while it
greylists, or a 5xx for an address it has no mailbox for. Use as `with Sink() as sink:`.
"""

import socketserver
import threading
import time
from dataclasses import dataclass


@dataclass
class Received:
    mail_from: str
    rcpt_to: list[str]
    data: bytes


def _address(argument: str) -> str:
    """The address in `FROM:<a@b> BODY=8BITMIME`, lowercase."""
    start, end = argument.find("<"), argument.find(">")
    return argument[start + 1 : end].strip().lower() if start != -1 and end > start else ""


class Sink:
    def __init__(self) -> None:
        self.received: list[Received] = []
        # For each address, the answers its next RCPT TOs get, in order, before they're taken again.
        self.answers: dict[str, list[str]] = {}
        self.lock = threading.Lock()
        sink = self

        class Session(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                sink.session(self.rfile, self.wfile)

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Session)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]

    def __enter__(self) -> "Sink":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_) -> None:
        self.server.shutdown()
        self.server.server_close()

    def answer_with(self, address: str, *answers: str) -> None:
        """The next RCPT TOs for `address` get these answers, such as "451 4.7.1 try later"."""
        with self.lock:
            self.answers[address.lower()] = list(answers)

    def to(self, address: str) -> list[Received]:
        with self.lock:
            return [each for each in self.received if address.lower() in each.rcpt_to]

    def wait_for(self, address: str, count: int = 1, within: float = 15) -> list[Received]:
        """The emails for `address`, once there are `count` of them, or as many as came in time."""
        deadline = time.monotonic() + within
        while time.monotonic() < deadline and len(self.to(address)) < count:
            time.sleep(0.05)
        return self.to(address)

    def session(self, rfile, wfile) -> None:
        def say(line: str) -> None:
            wfile.write(f"{line}\r\n".encode())
            wfile.flush()

        say("220 sink.test ESMTP")
        mail_from, rcpt_to = "", []
        while True:
            line = rfile.readline()
            if not line:
                return
            command, _, argument = line.decode(errors="replace").strip().partition(" ")
            verb = command.upper()
            if verb == "EHLO":
                say("250-sink.test")
                say("250-8BITMIME")
                say("250 SIZE 104857600")
            elif verb == "HELO":
                say("250 sink.test")
            elif verb == "MAIL":
                mail_from, rcpt_to = _address(argument), []
                say("250 2.1.0 ok")
            elif verb == "RCPT":
                address = _address(argument)
                with self.lock:
                    queued = self.answers.get(address, [])
                    answer = queued.pop(0) if queued else "250 2.1.5 ok"
                if answer.startswith("2"):
                    rcpt_to.append(address)
                say(answer)
            elif verb == "DATA":
                if not rcpt_to:
                    say("554 5.5.1 no valid recipients")
                    continue
                say("354 go ahead")
                lines = []
                while True:
                    data = rfile.readline()
                    if not data or data in (b".\r\n", b".\n"):
                        break
                    lines.append(data[1:] if data.startswith(b"..") else data)
                with self.lock:
                    self.received.append(Received(mail_from, rcpt_to, b"".join(lines)))
                mail_from, rcpt_to = "", []
                say("250 2.0.0 taken")
            elif verb in ("RSET", "NOOP"):
                mail_from, rcpt_to = ("", []) if verb == "RSET" else (mail_from, rcpt_to)
                say("250 2.0.0 ok")
            elif verb == "QUIT":
                say("221 2.0.0 bye")
                return
            else:
                say("502 5.5.2 not here")
