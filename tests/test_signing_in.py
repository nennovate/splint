"""Joining by signing in, at a stand-in for Google that checks what a host sends it."""

import base64
import hashlib
import html
import http.client
import json
import re
import subprocess
import secrets
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

from computers import BUILT, Agent, Computers, build


def setUpModule() -> None:
    build()


def encoded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Google:
    """Signs in whoever `account` says, and gives a token only for the right secret and verifier."""

    def __init__(self) -> None:
        self.codes: dict[str, tuple[dict, str, dict]] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                form = parse_qs(self.rfile.read(int(self.headers["content-length"])).decode())
                asked, redirect, account = outer.codes.pop(form["code"][0], (None, None, None))
                fits = (
                    asked is not None
                    and form["client_id"] == ["client-1"]
                    and form["client_secret"] == ["quiet"]
                    and form["redirect_uri"] == [redirect]
                    and encoded(hashlib.sha256(form["code_verifier"][0].encode()).digest())
                    == asked["code_challenge"]
                )
                claims = {
                    "iss": outer.at, "aud": "client-1", "azp": "client-1", "exp": int(time.time()) + 60,
                    "nonce": asked["nonce"], "email_verified": True, **account,
                } if fits else {}
                token = f"x.{encoded(json.dumps(claims).encode())}.y"
                body = json.dumps({"id_token": token} if fits else {"error": "invalid_grant"}).encode()
                self.send_response(200 if fits else 400)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.at = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def file(self, folder) -> str:
        """What Google gives whoever makes a web client."""
        path = folder / "google.json"
        path.write_text(json.dumps({"web": {
            "client_id": "client-1", "client_secret": "quiet",
            "auth_uri": f"{self.at}/o/oauth2/auth", "token_uri": f"{self.at}/token",
        }}))
        return str(path)

    def sign_in(self, link: str, account: dict) -> str:
        """Where the person's browser goes once they've signed in."""
        asked = {name: values[0] for name, values in parse_qs(urlsplit(link).query).items()}
        assert asked["code_challenge_method"] == "S256" and asked["scope"] == "openid email"
        code = secrets.token_urlsafe(8)
        self.codes[code] = (asked, asked["redirect_uri"], account)
        return "/join/done?" + urlencode({"state": asked["state"], "code": code})

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Browser:
    def __init__(self, port: int) -> None:
        self.port, self.cookie = port, ""

    def go(self, path: str, form: dict | None = None) -> tuple[int, str, dict]:
        asked = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        headers = {"cookie": f"theme=dark; {self.cookie}"}
        if form is not None:
            headers["content-type"] = "application/x-www-form-urlencoded"
        asked.request("GET" if form is None else "POST", path, form and urlencode(form), headers)
        answer = asked.getresponse()
        said = {name.lower(): value for name, value in answer.getheaders()}
        if "set-cookie" in said:
            self.cookie = said["set-cookie"].split(";")[0]
        body = answer.read().decode()
        asked.close()
        return answer.status, body, said


def code_in(page: str) -> str:
    found = re.search(r"this code: ([^<\s]+)<", page)
    assert found, page
    return html.unescape(found.group(1))


ANA = {"sub": "1", "email": "ana.diaz@team.example", "hd": "team.example"}
BEN = {"sub": "2", "email": "ben@team.example", "hd": "team.example"}


class SigningIn(unittest.TestCase):
    def setUp(self) -> None:
        self.all = Computers()
        self.addCleanup(self.all.close)
        self.google = Google()
        self.addCleanup(self.google.close)

    def host(self, **settings: str):
        return self.all.host(
            "a.example", SPLINT_GOOGLE_CLIENT=self.google.file(self.all.root), **settings
        )

    def signed_in(self, account: dict) -> tuple[Browser, str]:
        browser = Browser(self.all.at["a.example"])
        status, _, said = browser.go("/join")
        self.assertEqual(status, 303)
        for needed in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
            self.assertIn(needed, said["set-cookie"])
        status, page, _ = browser.go(self.google.sign_in(said["location"], account))
        return browser, page

    def join(self, account: dict, name: str):
        browser, _ = self.signed_in(account)
        _, page, _ = browser.go("/join/name", {"name": name})
        agent = self.all.agent(name)
        agent.link = agent.call("join", code=code_in(page))["link"]
        return agent

    def test_a_new_person_signs_in_picks_a_name_and_joins(self) -> None:
        self.host()
        browser, page = self.signed_in(ANA)
        self.assertIn('value="ana-diaz"', page)
        for wrong, why in (("Ana!", "lowercase"), ("admin", "taken"), ("", "lowercase")):
            _, page, _ = browser.go("/join/name", {"name": wrong})
            self.assertIn(why, page)
        _, page, said = browser.go("/join/name", {"name": "ana"})
        self.assertIn("script-src 'sha256-", said["content-security-policy"])
        code = code_in(page)
        self.assertTrue(code.startswith("ana~a.example/"))
        joined = self.all.agent("ana").call("join", code=code)
        self.assertEqual(joined["address"], "notes.ana~a.example")
        # Signing in again gives another code for the same name, and picks nothing.
        _, page = self.signed_in(ANA)
        self.assertTrue(code_in(page).startswith("ana~a.example/"))
        # Nobody else gets that name, however they ask.
        browser, _ = self.signed_in(BEN)
        self.assertIn("taken", browser.go("/join/name", {"name": "ana"})[1])
        self.all.hosts["a.example"].invite("cai")
        self.assertIn("taken", browser.go("/join/name", {"name": "cai"})[1])
        self.assertEqual(code_in(browser.go("/join/name", {"name": "ben"})[1]).split("/")[0], "ben~a.example")
        # A name is one person's: whoever runs the host can't invite someone else under it by mistake.
        with self.assertRaises(subprocess.CalledProcessError) as refused:
            self.all.hosts["a.example"].invite("ana")
        self.assertIn("another name", refused.exception.stderr)

    def test_a_name_once_used_is_never_picked_by_someone_else(self) -> None:
        host = self.host()
        self.join(ANA, "ana")
        subprocess.run([BUILT / "splint-host", "remove", "ana"], env=host.settings, check=True, capture_output=True)
        browser, _ = self.signed_in(BEN)
        self.assertIn("taken", browser.go("/join/name", {"name": "ana"})[1])

    def test_a_sign_in_works_only_in_its_own_browser_and_once(self) -> None:
        self.host()
        browser = Browser(self.all.at["a.example"])
        _, _, said = browser.go("/join")
        back = self.google.sign_in(said["location"], ANA)
        other = Browser(self.all.at["a.example"])
        self.assertIn("didn't start in this browser", other.go(back)[1])
        other.go("/join")
        self.assertIn("didn't start in this browser", other.go(back)[1])
        self.assertIn("didn't start in this browser", other.go("/join/name", {"name": "eve"})[1])
        # Before Google has said who it is, there's no name to pick.
        self.assertIn("didn't start in this browser", browser.go("/join/name", {"name": "eve"})[1])
        self.assertIn("didn't start in this browser", browser.go(back)[1])
        browser, _ = self.signed_in(ANA)
        browser.go("/join/name", {"name": "ana"})
        self.assertIn("didn't start in this browser", browser.go("/join/name", {"name": "eve"})[1])

    def test_a_teams_host_takes_its_own_people_and_none_are_strangers(self) -> None:
        self.host(SPLINT_TEAM="team.example")
        for account in ({"sub": "9", "email": "eve@team.example"}, {**ANA, "hd": "evil.example"}):
            _, page = self.signed_in(account)
            self.assertIn("isn't in it", page)
        ana, ben = self.join(ANA, "ana"), self.join(BEN, "ben")
        self.assertEqual(ana.call("find", who="ben")["at_your_host"], ["notes.ben~a.example"])
        (ana.project / "plan.md").write_text("Bay 3")
        for text in ("First", "Second"):
            sent = ana.call("send", to=["notes.ben~a.example"], text=text, files=["plan.md"])
            self.assertEqual(sent["to"], {"notes.ben~a.example": "sent"})
        self.assertEqual([one["they_wrote"] for one in ben.call("read")["new"]], ["First", "Second"])
        # Someone at another host is as much a stranger here as anywhere.
        self.all.host("b.example")
        eve = self.all.joined("eve", "b.example")
        (eve.project / "x.md").write_text("x")
        said = eve.call("send", to=[ben.link], text="Hi", files=["x.md"])["to"]["notes.ben~a.example"]
        self.assertIn("no files", said)
        # So is someone who only says they're Ana, with keys this host doesn't list for her.
        evil = Computers()
        self.addCleanup(evil.close)
        evil.host("a.example")
        evil.joined("ana", "a.example")
        fake = Agent(evil.root / "ana", self.all.at, session="s2")
        evil.agents.append(fake)
        (fake.project / "x.md").write_text("x")
        said = fake.call("send", to=[ben.link], text="Hi", files=["x.md"])["to"]["notes.ben~a.example"]
        self.assertIn("no files", said)

    def test_pages_for_people(self) -> None:
        self.all.host("b.example")
        browser = Browser(self.all.at["b.example"])
        self.assertIn("Joining here takes a code", browser.go("/join")[1])
        self.assertIn("Join Splint on b.example", browser.go("/")[1])
        self.assertIn("Write to notes.ben", browser.go("/notes.ben")[1])
        for wrong in ("/%3Cscript%3E", "/x.y.z", "/ben"):
            status, page, _ = browser.go(wrong)
            self.assertEqual((status, "<script" in page), (404, False))


if __name__ == "__main__":
    unittest.main()
