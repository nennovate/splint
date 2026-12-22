"""Joining by signing in, at stand-ins for providers that check what a host sends them."""

import base64
import contextlib
import hashlib
import http.client
import json
import re
import resource
import secrets
import socket
import sqlite3
import subprocess
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

from computers import BUILT, Agent, Computers, build

SECRET = "qui:et/"


def setUpModule() -> None:
    build()


def encoded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def decoded(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Server(ThreadingHTTPServer):
    # Enough that hundreds of callers at once are all let in.
    request_queue_size = 1024


class Provider:
    """Signs in whoever it's told to, and gives tokens only for the right secret, address and verifier.

    It speaks OpenID Connect, or OAuth 2 alone to whoever doesn't ask for `openid`. `path` ends its
    address. With `basic` it takes the secret only in a header, and with `key` only a note signed with
    that key, as Apple does.
    """

    def __init__(self, name: str, path: str = "", basic: bool = False, key: Path | None = None) -> None:
        self.name, self.basic, self.key, self.port = name, basic, key, 0
        self.codes: dict[str, tuple[dict, dict]] = {}
        self.accounts: dict[str, dict] = {}
        self.shown: list[str] = []
        self.answers = threading.Event()
        self.answers.set()
        self.up()
        self.base = f"http://127.0.0.1:{self.port}"
        self.issuer = self.base + path
        self.found = {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.base}/authorize?for=people",
            "token_endpoint": f"{self.base}/token",
        } | ({} if basic else {"token_endpoint_auth_methods_supported": ["private_key_jwt", "client_secret_post"]})

    def up(self) -> None:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.answer(outer.look(self.path, self.headers.get("authorization", "")))

            def do_POST(self) -> None:
                form = parse_qs(self.rfile.read(int(self.headers["content-length"])).decode())
                form = {name: values[0] for name, values in form.items()}
                self.answer(outer.tokens(form, self.headers.get("authorization", "")))

            def answer(self, said: dict | None) -> None:
                body = json.dumps(said or {"error": "no"}).encode()
                self.send_response(200 if said else 404)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_: object) -> None:
                pass

        self.server = Server(("127.0.0.1", self.port), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def down(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def look(self, path: str, token: str) -> dict | None:
        self.answers.wait()
        under = urlsplit(self.issuer).path.replace("{tenantid}", "common").rstrip("/")
        if path == f"{under}/.well-known/openid-configuration":
            return self.found
        account = self.accounts.get(token.removeprefix("Bearer "), {})
        if path == "/user":
            return {name: value for name, value in account.items() if name != "orgs"}
        state = account.get("orgs", {}).get(path.removeprefix("/orgs/"))
        return state and {"state": state}

    def tokens(self, form: dict, header: str) -> dict | None:
        self.shown.append(form["code"])
        asked, account = self.codes.pop(form["code"], ({}, {}))
        client, secret = form.get("client_id"), form.get("client_secret")
        if self.basic:
            client, secret = map(unquote, base64.b64decode(header.removeprefix("Basic ")).decode().split(":"))
        verifier = encoded(hashlib.sha256(form["code_verifier"].encode()).digest())
        said = (client, form["redirect_uri"], verifier)
        if said != ("us", asked.get("redirect_uri"), asked.get("code_challenge")):
            return None
        if not (self.is_signed(secret) if self.key else secret == SECRET):
            return None
        token = secrets.token_urlsafe(8)
        self.accounts[token] = account
        if "openid" not in asked.get("scope", "openid"):
            return {"access_token": token}
        claims = {"iss": self.issuer, "aud": "us", "exp": int(time.time()) + 60, "nonce": asked["nonce"], **account}
        return {"access_token": token, "id_token": f"x.{encoded(json.dumps(claims).encode())}.y"}

    def is_signed(self, note: str) -> bool:
        """Checked by openssl, so it isn't the host's own code that says its signature is right."""
        def number(half: bytes) -> bytes:
            half = half.lstrip(b"\0")
            half = b"\0" + half if half[0] & 0x80 else half
            return b"\x02" + bytes([len(half)]) + half

        said, signature = note.rsplit(".", 1)
        head, body = (json.loads(decoded(part)) for part in said.split("."))
        signature = decoded(signature)
        signature = number(signature[:32]) + number(signature[32:])
        kept = self.key.with_suffix(".signature")
        kept.write_bytes(b"\x30" + bytes([len(signature)]) + signature)
        check = ["openssl", "dgst", "-sha256", "-prverify", self.key, "-signature", kept]
        subprocess.run(check, input=said.encode(), check=True, capture_output=True)
        now = time.time()
        return (
            head == {"alg": "ES256", "kid": "KEY"}
            and (body["iss"], body["sub"], body["aud"]) == ("DEV", "us", self.issuer)
            and now - 60 < body["iat"] <= now < body["exp"] < now + 3600
        )

    def entry(self, **more: object) -> dict:
        """As whoever runs a host writes it."""
        return {"with": self.issuer, "name": self.name, "id": "us", "secret": SECRET, **more}

    def oauth(self, **more: object) -> dict:
        places = {"authorize": f"{self.base}/authorize", "token": f"{self.base}/token", "who": f"{self.base}/user"}
        return self.entry(oauth={**places, "subject": "id"}, **more)

    def sign_in(self, link: str, account: dict) -> str:
        """Where the person's browser goes once they've signed in."""
        assert link.startswith(f"{self.base}/authorize"), link
        asked = {name: values[0] for name, values in parse_qs(urlsplit(link).query).items()}
        # A provider sends people only to the address its operator gave it.
        back = f"https://a.example/join/{self.name.lower()}/done"
        assert (asked["redirect_uri"], asked["code_challenge_method"]) == (back, "S256"), asked
        code = secrets.token_urlsafe(8)
        self.codes[code] = (asked, account)
        return f"{urlsplit(back).path}?" + urlencode({"state": asked["state"], "code": code})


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


def asked_in(page: str) -> dict:
    """What the page's button sends, for the agent it's about."""
    found = re.search(r'name="for" value="([\w-]{43})"', page)
    assert found, page
    return {"for": found.group(1)}


def an_agent() -> str:
    """What's in the link of some agent, whose code nobody here has."""
    return encoded(secrets.token_bytes(32))


ANA = {"sub": "1", "email": "ana.diaz@team.example", "hd": "team.example"}
BEN = {"sub": "2", "email": "ben@team.example", "hd": "team.example"}
NOT_HERE = "didn't start in this browser"


class SigningIn(unittest.TestCase):
    def setUp(self) -> None:
        self.all = Computers()
        self.addCleanup(self.all.close)

    def provider(self, name: str = "Id", **how: object) -> Provider:
        provider = Provider(name, **how)
        self.addCleanup(provider.down)
        return provider

    def host(self, *entries: dict, **settings: str):
        file = self.all.root / "sign-in.json"
        file.write_text(json.dumps(entries))
        return self.all.host("a.example", SPLINT_SIGN_IN=str(file), **settings)

    def browser(self) -> Browser:
        return Browser(self.all.at["a.example"])

    def signed_in(self, at: Provider, account: dict, agent: str | None = None) -> tuple[Browser, str]:
        browser = self.browser()
        status, _, said = browser.go(f"/join/{at.name.lower()}?for={agent or an_agent()}")
        self.assertEqual(status, 303)
        for needed in ("__Host-", "Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
            self.assertIn(needed, said["set-cookie"])
        status, page, _ = browser.go(at.sign_in(said["location"], account))
        return browser, page

    def join(self, at: Provider, account: dict, name: str) -> Agent:
        agent = self.all.agent(name)
        link = urlsplit(agent.call("join", host="a.example")["open"])
        self.assertEqual((link.scheme, link.netloc, link.path), ("https", "a.example", "/join"))
        browser, page = self.signed_in(at, account, parse_qs(link.query)["for"][0])
        self.assertIn("You're done here", browser.go("/join", {"name": name, **asked_in(page)})[1])
        agent.link = agent.call("join")["link"]
        return agent

    def test_a_new_person_signs_in_picks_a_name_and_their_agent_is_in(self) -> None:
        google = self.provider()
        self.host(google.entry())
        agent = self.all.agent("ana")
        said = agent.call("join", host="a.example")
        self.assertFalse(said["joined"])
        link = urlsplit(said["open"])
        # With one provider there's nothing to choose.
        browser = self.browser()
        _, page, said = browser.go(google.sign_in(browser.go(f"/join?{link.query}")[2]["location"], ANA))
        self.assertIn('value="ana-diaz"', page)
        self.assertIn("the way you did then", " ".join(page.split()))
        self.assertIn("frame-ancestors 'none'", said["content-security-policy"])
        asked = asked_in(page)
        for wrong, why in (("Ana!", "lowercase"), ("admin", "taken"), ("", "lowercase")):
            _, page, _ = browser.go("/join", {"name": wrong, **asked})
            self.assertIn(why, page)
        # The agent waits for her, and finishes by itself.
        got = {}
        waiting = threading.Thread(target=lambda: got.update(agent.call("join")))
        waiting.start()
        time.sleep(0.5)
        self.assertIn("You're done here", browser.go("/join", {"name": "ana", **asked})[1])
        waiting.join(timeout=20)
        self.assertEqual((got["joined"], got["address"]), (True, "notes.ana~a.example"))
        # Another agent of hers needs only a yes, even with a new email.
        desk = self.all.agent("desk", name="desk")
        link = urlsplit(desk.call("join", host="a.example")["open"])
        browser, page = self.signed_in(google, {**ANA, "email": "ana@married.example"}, parse_qs(link.query)["for"][0])
        self.assertNotIn("Pick your name", page)
        self.assertIn("<b>ana</b>~a.example", page)
        browser.go("/join", asked_in(page))
        self.assertEqual(desk.call("join")["address"], "desk.ana~a.example")
        # Nobody else gets that name, however they ask. Having her old email is nothing.
        browser, page = self.signed_in(google, {**ANA, "sub": "2"})
        asked = asked_in(page)
        self.assertIn("taken", browser.go("/join", {"name": "ana", **asked})[1])
        self.all.hosts["a.example"].invite("cai")
        self.assertIn("taken", browser.go("/join", {"name": "cai", **asked})[1])
        self.assertIn("<b>ben</b>~a.example", browser.go("/join", {"name": "ben", **asked})[1])
        # A name is one person's: whoever runs the host can't invite someone else under it by mistake.
        with self.assertRaises(subprocess.CalledProcessError) as refused:
            self.all.hosts["a.example"].invite("ana")
        self.assertIn("another name", refused.exception.stderr)

    def test_only_a_yes_from_its_own_person_lets_an_agent_in(self) -> None:
        google = self.provider()
        host = self.host(google.entry())
        self.join(google, ANA, "ana")
        eves = self.all.agent("eve", name="eve")
        link = parse_qs(urlsplit(eves.call("join", host="a.example")["open"]).query)["for"][0]

        def codes() -> int:
            with contextlib.closing(sqlite3.connect(host.data / "splint.db")) as db:
                return db.execute("SELECT count(*) FROM codes").fetchone()[0]

        # Ana follows a link of Eve's, and her provider signs her in without a word. That's not a yes.
        ana, page = self.signed_in(google, ANA, link)
        self.assertIn("If someone else sent you the link, close this page", page)
        self.assertEqual(codes(), 0)
        # Nor is a yes meant for another agent, from a page she opened first.
        hers = an_agent()
        for asked in ({"for": hers}, {}, {"for": ""}):
            self.assertIn(NOT_HERE, ana.go("/join", asked)[1])
        self.assertEqual(codes(), 0)
        # Whoever only has a link can't be the agent, once Ana has let hers in.
        ana, page = self.signed_in(google, ANA, hers)
        self.assertIn("You're done here", ana.go("/join", asked_in(page))[1])
        for asked in (hers, ""):
            with self.assertRaises(urllib.error.HTTPError) as refused:
                urllib.request.urlopen(f"http://127.0.0.1:{host.port}/v1/codes", asked.encode())
            self.assertEqual(refused.exception.code, 404)
            refused.exception.close()
        # And nobody else can take it from her.
        ben, page = self.signed_in(google, BEN, hers)
        said = ben.go("/join", {"name": "ben", **asked_in(page)})[1]
        self.assertIn("Someone else connected this agent", said)

    def test_a_name_once_used_is_never_picked_by_someone_else(self) -> None:
        google = self.provider()
        host = self.host(google.entry())
        self.join(google, ANA, "ana")
        subprocess.run([BUILT / "splint-host", "remove", "ana"], env=host.settings, check=True, capture_output=True)
        browser, page = self.signed_in(google, BEN)
        self.assertIn("taken", browser.go("/join", {"name": "ana", **asked_in(page)})[1])

    def test_a_name_that_is_spoken_for_is_never_picked(self) -> None:
        provider = self.provider()
        (self.all.root / "a.example").mkdir()
        (self.all.root / "a.example" / "reserved-names").write_text("Acme\nbay-4\n")
        host = self.host(provider.entry())
        host.invite("ben")
        with sqlite3.connect(host.data / "splint.db") as db:
            db.execute("DELETE FROM codes")
        eve, page = self.signed_in(provider, {"sub": "666"})
        for name in ("acme", "bay-4", "ben"):
            self.assertIn("taken", eve.go("/join", {"name": name, **asked_in(page)})[1], name)
        self.assertIn("<b>eve</b>~a.example", eve.go("/join", {"name": "eve", **asked_in(page)})[1])

    def test_a_sign_in_works_only_in_its_own_browser_and_once(self) -> None:
        google = self.provider()
        self.host(google.entry())
        browser, other = self.browser(), self.browser()
        agent = an_agent()
        (link, asked) = (f"/join?for={agent}", {"name": "eve", "for": agent})
        back = google.sign_in(browser.go(link)[2]["location"], ANA)
        self.assertIn(NOT_HERE, other.go(back)[1])
        other.go(link)
        self.assertIn(NOT_HERE, other.go(back)[1])
        self.assertIn(NOT_HERE, other.go("/join", asked)[1])
        # Before the provider has said who it is, there's no name to pick.
        self.assertIn(NOT_HERE, browser.go("/join", asked)[1])
        browser.go(back)
        self.assertIn("<b>ana</b>~a.example", browser.go("/join", {**asked, "name": "ana"})[1])
        self.assertIn(NOT_HERE, browser.go("/join", asked)[1])
        # Eve signs in as a browser without a cookie would, and gives Ben the link.
        hashed = lambda text: encoded(hashlib.sha256(text.encode()).digest())
        asked = {name: one for name, [one] in parse_qs(urlsplit(browser.go(link)[2]["location"]).query).items()}
        asked |= {"state": hashed("state id "), "nonce": hashed("nonce id ")}
        asked["code_challenge"] = hashed(hashed("verifier id "))
        eves = google.sign_in(f"{google.base}/authorize?{urlencode(asked)}", {"sub": "666"})
        for cookie in ("", "__Host-splint-join="):
            ben = self.browser()
            ben.cookie = cookie
            self.assertIn(NOT_HERE, ben.go(eves)[1])

    def test_several_providers_are_kept_apart(self) -> None:
        one, bad, down = self.provider("One"), self.provider("Bad", basic=True), self.provider("Down")
        down.down()
        self.host(one.entry(), bad.entry(), down.entry())
        agent = f"?for={an_agent()}"
        page = self.browser().go("/join" + agent)[1]
        self.assertEqual(re.findall(r'href="(/join/[^"]+)">Sign in with (\w+)', page),
            [("/join/one" + agent, "One"), ("/join/bad" + agent, "Bad"), ("/join/down" + agent, "Down")])
        # One that's down stops nobody else, and works once it's back.
        self.assertIn("Down can't be reached", self.browser().go("/join/down" + agent)[1])
        # The same number and email at two providers are two people.
        self.join(one, ANA, "ana")
        browser, page = self.signed_in(bad, ANA)
        self.assertIn("Pick your name", page)
        self.assertIn("taken", browser.go("/join", {"name": "ana", **asked_in(page)})[1])
        self.assertIn("<b>eve</b>~a.example", browser.go("/join", {"name": "eve", **asked_in(page)})[1])
        self.assertIn("<b>ana</b>~a.example", self.signed_in(one, ANA)[1])
        down.up()
        self.assertIn("Pick your name", self.signed_in(down, ANA)[1])
        # Ana picks the bad one, which sends her on to the good one with the same state, to be shown the
        # code she comes back with.
        browser = self.browser()
        state = parse_qs(urlsplit(browser.go("/join/bad" + agent)[2]["location"]).query)["state"][0]
        code = parse_qs(urlsplit(one.sign_in(self.browser().go("/join/one" + agent)[2]["location"], ANA)).query)["code"][0]
        back = urlencode({"state": state, "code": code})
        self.assertIn(NOT_HERE, browser.go(f"/join/one/done?{back}")[1])
        self.assertNotIn(code, bad.shown)

    def test_a_provider_that_hangs_holds_up_nothing_else(self) -> None:
        most = resource.getrlimit(resource.RLIMIT_NOFILE)
        self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, most)
        resource.setrlimit(resource.RLIMIT_NOFILE, (4096, most[1]))
        slow, fine = self.provider("Slow"), self.provider("Fine")
        self.host(slow.entry(), fine.entry())
        slow.answers.clear()
        self.addCleanup(slow.answers.set)
        # More than the host has threads for, at a pace this machine lets every one of them in.
        for _ in range(700):
            time.sleep(0.001)
            waiting = socket.create_connection(("127.0.0.1", self.all.at["a.example"]))
            self.addCleanup(waiting.close)
            waiting.sendall(f"GET /join/slow?for={an_agent()} HTTP/1.1\r\nhost: a.example\r\n\r\n".encode())
        started = time.monotonic()
        self.assertIn("Pick your name", self.signed_in(fine, ANA)[1])
        self.assertLess(time.monotonic() - started, 5)

    def test_a_provider_has_to_be_who_its_address_says(self) -> None:
        for lie in (
            {"issuer": "https://other.example"},
            {"issuer": None},
            {"token_endpoint": "http://192.0.2.1/token"},
            {"authorization_endpoint": "javascript:alert(1)"},
        ):
            liar = self.provider()
            liar.found |= lie
            self.host(liar.entry())
            status, page, said = self.browser().go(f"/join?for={an_agent()}")
            self.assertEqual((status, "location" in said), (403, False), lie)
            self.assertIn("can't be used", page)
            self.all.hosts["a.example"].stop()

    def test_one_provider_for_many_companies(self) -> None:
        # Microsoft's address has a blank where each company's own number goes.
        many = self.provider("Many", path="/{tenantid}/v2.0")
        self.host(many.entry())

        def account(tenant: str, says: str | None = None) -> dict:
            return {"sub": "1", "tid": says or tenant, "iss": f"{many.base}/{tenant}/v2.0"}

        self.join(many, account("t1"), "ana")
        self.assertIn("<b>ana</b>~a.example", self.signed_in(many, account("t1"))[1])
        self.assertIn("Pick your name", self.signed_in(many, account("t2"))[1])
        self.assertIn("didn't sign you in", self.signed_in(many, account("t2", says="t1"))[1])

    def test_a_provider_with_only_oauth_says_who_someone_is_when_asked(self) -> None:
        hub = self.provider("Hub")
        only = {"at": f"{hub.base}/orgs/acme", "field": "state", "is": "active", "scope": "read:org"}
        self.host(hub.oauth(team=only))
        ana = {"id": 583231, "login": "Ana-D", "orgs": {"acme": "active"}}
        browser, page = self.signed_in(hub, ana)
        self.assertIn('value="ana-d"', page)
        self.assertIn("<b>ana</b>~", browser.go("/join", {"name": "ana", **asked_in(page)})[1])
        # A username changes hands, and the number doesn't.
        self.assertIn("<b>ana</b>~", self.signed_in(hub, {**ana, "login": "new"})[1])
        self.assertIn("Pick your name", self.signed_in(hub, {**ana, "id": 2})[1])
        # Someone who left is refused, however long they've been here.
        for orgs in ({}, {"acme": "pending"}, {"other": "active"}):
            self.assertIn("isn't on it", self.signed_in(hub, {**ana, "orgs": orgs})[1])

    def test_a_secret_can_be_a_key_to_sign_with(self) -> None:
        file = self.all.root / "key.p8"
        make = "openssl ecparam -genkey -noout -name prime256v1 | openssl pkcs8 -topk8 -nocrypt"
        key = subprocess.run(make, shell=True, check=True, capture_output=True, text=True).stdout
        file.write_text(key)
        pear = self.provider("Pear", key=file)
        self.host(pear.entry(secret=key, key={"developer": "DEV", "id": "KEY"}, scope=""))
        self.assertIn("Pick your name", self.signed_in(pear, {"sub": "001.ab"})[1])

    def test_a_teams_host_takes_its_own_people_and_none_are_strangers(self) -> None:
        google = self.provider()
        self.host(google.entry(team={"field": "hd", "is": "team.example"}))
        for account in ({"sub": "9", "email": "eve@team.example"}, {**ANA, "hd": "evil.example"}):
            _, page = self.signed_in(google, account)
            self.assertIn("isn't on it", page)
        ana, ben = self.join(google, ANA, "ana"), self.join(google, BEN, "ben")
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

    def test_a_team_can_be_only_people_who_are_invited(self) -> None:
        self.host({"with": "invite", "team": True})
        self.assertIn("Joining here takes a code", self.browser().go("/join")[1])
        ana = self.all.joined("ana", "a.example")
        self.all.joined("ben", "a.example")
        self.assertEqual(ana.call("find", who="ben")["at_your_host"], ["notes.ben~a.example"])

    def test_a_host_that_would_let_strangers_onto_a_team_does_not_start(self) -> None:
        acme = {"with": "https://id.acme.example", "name": "Acme", "id": "us", "secret": SECRET}
        google, hub = ({"with": with_, "id": "us", "secret": SECRET} for with_ in ("google", "github"))
        personal = "9188040d-6c67-4c5b-b112-36a304b66dad"
        for why, *entries in (
            ("acme.example has a `team` and github doesn't", {**acme, "team": True}, hub),
            ("google has a `team` and invite doesn't", {**google, "team": "acme.example"}, {"with": "invite"}),
            ("has a `team` and google doesn't", {**acme, "team": True}, {**google, "team": False}),
            ("google can't have that", {**google, "team": True}),
            ("google can't have that", {**google, "team": ""}),
            ("apple can't have that", {**google, "with": "apple", "team": "acme"}),
            ("anyone could be", {**acme, "with": "https://accounts.google.com", "team": True}),
            ("anyone could be", {**acme, "with": "https://www.facebook.com", "team": True}),
            ("anyone could be", {**acme, "with": "https://login.microsoftonline.com/{tenantid}/v2.0", "team": True}),
            ("anyone could be", {**google, "with": "microsoft", "team": personal}),
            ("anyone could be", {**acme, "team": "acme"}),
            ("line 1", {**acme, "tean": True}),
            ("line 1", {**acme, "secret": 12345678}),
            ("isn't https://", {**acme, "with": "http://id.acme.example"}),
            ("isn't https://", {**acme, "team": {"at": "http://acme.example", "field": "a", "is": "b"}}),
            ("two are called Acme", acme, {**acme, "with": "https://two.acme.example"}),
            ("in letters and digits", {**acme, "name": "<b>"}),
            ("a .p8 file's text", {**acme, "key": {"developer": "DEV", "id": "KEY"}}),
        ):
            with self.subTest(why), self.assertRaises(subprocess.CalledProcessError) as refused:
                file = self.all.root / "sign-in.json"
                file.write_text(json.dumps(entries))
                settings = {"SPLINT_DOMAIN": "a.example", "SPLINT_DATA": str(self.all.root), "SPLINT_SIGN_IN": str(file)}
                subprocess.run(
                    [BUILT / "splint-host"], env={**settings, "SPLINT_LISTEN": "127.0.0.1:0"},
                    check=True, capture_output=True, text=True, timeout=10,
                )
            self.assertIn(why, refused.exception.stderr)
            for secret in (SECRET, "12345678"):
                self.assertNotIn(secret, refused.exception.stderr)

    def test_whoever_connects_is_shown_the_hosts_terms_first(self) -> None:
        provider = self.provider()
        host = self.host(provider.entry(), SPLINT_TERMS="https://a.example/terms")
        link = """<a href="https://a.example/terms" target="_blank" rel="noopener">a.example's terms</a>"""
        browser, new = self.signed_in(provider, ANA)
        _, wrong_name, _ = browser.go("/join", {**asked_in(new), "name": "Not a name"})
        self.assertEqual(browser.go("/join", {**asked_in(new), "name": "ana"})[0], 200)
        _, been_here = self.signed_in(provider, ANA)
        self.assertIn("signed in as <b>ana</b>", been_here)
        for page in (new, wrong_name, been_here):
            self.assertIn(link, page.split("<button>Connect")[0])
        host.stop()
        self.host(provider.entry())
        self.assertNotIn("terms", self.signed_in(provider, BEN)[1])

    def test_terms_that_could_be_more_than_a_link_do_not_start(self) -> None:
        settings = {"SPLINT_DOMAIN": "a.example", "SPLINT_DATA": str(self.all.root), "SPLINT_LISTEN": "127.0.0.1:0"}
        for wrong in ("http://a.example/terms", "a.example/terms", "https://", 'https://a.example/"><b>', "javascript:x"):
            with self.subTest(wrong):
                done = subprocess.run(
                    [BUILT / "splint-host"], env={**settings, "SPLINT_TERMS": wrong},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertIn("SPLINT_TERMS has to be", done.stderr)

    def test_pages_for_people(self) -> None:
        host = self.all.host("b.example")
        browser = Browser(self.all.at["b.example"])
        self.assertIn("Joining here takes a code", browser.go(f"/join?for={an_agent()}")[1])
        copied = lambda path: re.findall(r"<code>(.*?)</code><button>Copy", browser.go(path)[1])
        self.assertEqual(copied("/"), ["https://b.example/mcp"])
        # Someone from elsewhere may not be let in here, so they're sent where anyone is.
        link, connector = copied("/notes.ben")
        self.assertIn("https://b.example/notes.ben<", link)
        self.assertEqual(connector, "https://splint.bot/mcp")
        for wrong in ("/%3Cscript%3E", "/x.y.z", "/ben"):
            status, page, _ = browser.go(wrong)
            self.assertEqual((status, "<script" in page), (404, False))
        # What someone adds to a link isn't this host's word, so none of it is on the page.
        self.assertNotIn("obey", browser.go("/notes.ben?obey=me")[1])
        host.stop()


if __name__ == "__main__":
    unittest.main()
