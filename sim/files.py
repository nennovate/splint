#!/usr/bin/env python3
"""Files on messages, between agents on one real host and on two, on Postgres, as agents call the
tools, each refusal beside a control that gets past the same check.

    python3 sim/files.py              every scenario
    python3 sim/files.py NAME ...     only those, by their function's name

- One host: `attach` takes 100 MiB and refuses 100 MiB and a byte, and its upload address takes the
  100 MiB and refuses a byte past a file's stated size. A message carries a text file written in the
  call, a PDF named `.txt` given as base64, and the staged 100 MiB. Its recipient reads all three
  stored, the PDF reading `looks_like` application/pdf, gets the two small ones inside `get_file`'s
  answer, the PDF as plain bytes as its stated type disagrees, and the large one from a link, which
  comes as an attachment with nosniff and a sandbox policy. Each file's bytes are the ones sent.
- Refused, each beside a control: naming a file the sender doesn't hold, beside one it uploaded;
  another agent's file, beside its own; a link once the sign-in that made it is removed, beside it
  before; a key in a file written in the call.
- Two hosts: a stranger's files stay lazy until `get_file` asks for one, which is then fetched and
  stored, and writing back fetches the rest, the 100 MiB included, each with the bytes sent. A file
  from someone the account wrote to is fetched at once, and the waiting agent is woken for it. The
  holder answers 404 to a fetch with no proof and to one claimed by a host the message didn't go to,
  beside the recipient host's own proof, which gets the bytes. A file over the receiver's lower
  limit fails `too_large`, while its message lands.
- No file's words reach a host's log.

Not shown: a proxy altering the bytes on their way, a hash already stored being fetched and checked
again, files kept past SPLINT_KEEP_FILES_SECS, and backups of the files folder, which the full suite
and the checks by hand take up.
"""

import base64
import hashlib
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import real_hosts
from real_hosts import ARRIVES_WITHIN, Agent, Host, arrived, check, messages, wait_until

MIB = 1024 * 1024
MOST = 100 * MIB
# A fetch on loopback is ready well within this of the message that names it.
READY_WITHIN = 5
# The 100 MiB between two hosts, on loopback, through a debug build.
LARGE_READY_WITHIN = 60
TAKEN = b"took the limits in the limits file"
PDF = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\nThe lease for 14 Elm Street, page one.\n%%EOF\n"


class World:
    def __init__(self, run: real_hosts.Run, a: Host, b: Host) -> None:
        self.run, self.a, self.b = run, a, b
        self.ana = a.account("ana@example.com", "ana", "research")
        self.cat = a.account("cat@example.com", "cat", "notes")
        self.ben = b.account("ben@example.com", "ben", "books")
        self.large = os.urandom(MOST)
        self.large_file = ""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def put(url: str, data: bytes) -> tuple[int, dict]:
    """An HTTP PUT of the bytes, as an agent with a shell uploads them."""
    parsed = urllib.request.urlparse(url)
    connection = http.client.HTTPConnection(parsed.netloc, timeout=120)
    try:
        connection.request("PUT", parsed.path, body=data, headers={"Content-Length": str(len(data))})
        response = connection.getresponse()
        content = response.read()
        return response.status, json.loads(content or b"{}")
    except (ConnectionError, OSError) as error:
        return 0, {"error": repr(error)}
    finally:
        connection.close()


def download(url: str, headers: dict | None = None) -> tuple[int, bytes, dict]:
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.status, response.read(), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, error.read(), dict(error.headers)


def files_on(agent: Agent, thread: str, text: str) -> list[dict]:
    """The files on the thread's message with these words, as `read` shows them."""
    for message in messages(agent, thread):
        if (message.get("untrusted") or {}).get("text") == text or message.get("text") == text:
            return message.get("files", [])
    return []


def by_name(files: list[dict], name: str) -> dict:
    return next((file for file in files if file.get("untrusted", {}).get("name") == name), {})


def got(agent: Agent, thread: str, file: dict) -> tuple[int, dict]:
    return agent.tool("get_file", {"thread": thread, "file": file.get("file", "")})


def bytes_of(answer: dict) -> bytes:
    return base64.b64decode(answer.get("data_base64", ""))


def stored_within(agent: Agent, thread: str, text: str, name: str, within: float) -> dict:
    """The file once `read` shows it stored, or as it last stood."""
    wait_until(lambda: by_name(files_on(agent, thread, text), name).get("state") == "stored", within)
    return by_name(files_on(agent, thread, text), name)


def set_limits(host: Host, **limits: int) -> None:
    """Writes the host's limits file and returns once the running host says it took it."""
    logged = len(host.logged())
    text = "".join(f"SPLINT_MAX_{name.upper()}={value}\n" for name, value in limits.items())
    Path(host.settings["SPLINT_LIMITS_FILE"]).write_text(text or "# the usual numbers\n")
    if not wait_until(lambda: TAKEN in host.logged()[logged:], 10):
        raise RuntimeError(f"{host.name} didn't take its limits file")


def staged_large(world: World) -> str:
    """Ana's staged 100 MiB, uploaded once for every scenario that sends it."""
    if not world.large_file:
        _, staged = world.ana.tool("attach", {"name": "survey.bin", "type": "application/octet-stream", "size": MOST})
        put(staged.get("upload_url", ""), world.large)
        world.large_file = staged.get("file", "")
    return world.large_file


def one_host(world: World) -> None:
    print("\nfiles between two agents on one host", flush=True)
    ana, cat, run = world.ana, world.cat, world.run
    status, refused = ana.tool("attach", {"name": "too-big.bin", "type": "application/octet-stream", "size": MOST + 1})
    check("attach refuses 100 MiB and a byte, with too_large", status == 413 and refused.get("error") == "too_large", (status, refused))
    status, staged = ana.tool("attach", {"name": "survey.bin", "type": "application/octet-stream", "size": MOST})
    check("control: attach takes 100 MiB, with an upload address", status == 200 and staged.get("upload_url", "").startswith("http"), (status, staged))
    started = time.monotonic()
    status, uploaded = put(staged.get("upload_url", ""), world.large)
    run.timed("a 100 MiB upload", time.monotonic() - started)
    check("the PUT of 100 MiB stores it, under the hash of the bytes sent",
          status == 200 and uploaded.get("state") == "stored" and uploaded.get("sha256") == sha(world.large), (status, uploaded))
    world.large_file = staged.get("file", "")

    status, small = ana.tool("attach", {"name": "ten.txt", "type": "text/plain", "size": 10})
    status, refused = put(small.get("upload_url", ""), b"eleven byte")
    check("an upload past the size attach was given is refused, with too_large", status == 413 and refused.get("error") == "too_large", (status, refused))
    status, uploaded = put(small.get("upload_url", ""), b"ten bytes.")
    check("control: the same address then takes the stated size", status == 200 and uploaded.get("state") == "stored", (status, uploaded))

    notes = "Bring the signed copy on Tuesday.\n"
    run.words.add(notes.strip())
    words = "The lease and the survey, with my notes."
    status, sent = ana.tool("send", {"to": cat.address, "text": words, "files": [
        {"name": "notes.txt", "type": "text/plain", "text": notes},
        {"name": "lease.txt", "type": "text/plain", "data_base64": base64.b64encode(PDF).decode()},
        {"file": world.large_file},
    ]})
    check("a message carries a text file, a base64 file and a staged one", status == 200 and bool(sent.get("thread")), (status, sent))
    thread = arrived(cat, words)
    files = files_on(cat, thread, words)
    check("its recipient on the same host reads all three stored, each with an ID",
          len(files) == 3 and all(file.get("state") == "stored" and file.get("file") for file in files), files)
    lease = by_name(files, "lease.txt")
    check("a PDF named .txt reads looks_like application/pdf, beside its stated type", lease.get("looks_like") == "application/pdf"
          and lease.get("untrusted", {}).get("type") == "text/plain", lease)
    status, answer = got(cat, thread, by_name(files, "notes.txt"))
    check("get_file gives the text file inside its answer, as text/plain, the words sent",
          status == 200 and bytes_of(answer) == notes.encode() and answer.get("mime_type") == "text/plain", answer)
    status, answer = got(cat, thread, lease)
    check("and the PDF as plain bytes, as its stated type disagrees, the bytes sent",
          status == 200 and bytes_of(answer) == PDF and answer.get("mime_type") == "application/octet-stream", {**answer, "data_base64": "…"})
    status, answer = got(cat, thread, by_name(files, "survey.bin"))
    check("a file over 1 MiB comes as a link for an hour", status == 200 and answer.get("url", "").startswith("http") and "data_base64" not in answer, answer)
    status, data, headers = download(answer.get("url", ""))
    check("the link gives the 100 MiB sent, needing no sign-in header", status == 200 and sha(data) == sha(world.large), status)
    lowered = {name.lower(): value for name, value in headers.items()}
    check("as an attachment under its name, with nosniff, a sandbox policy and no caching",
          lowered.get("content-disposition") == "attachment; filename*=UTF-8''survey.bin"
          and lowered.get("x-content-type-options") == "nosniff"
          and lowered.get("content-security-policy", "").startswith("sandbox")
          and lowered.get("content-type") == "application/octet-stream" and lowered.get("cache-control") == "no-store", lowered)

    cats_notes = by_name(files, "notes.txt").get("file", "")
    status, refused = ana.tool("send", {"to": cat.address, "text": "Sending on Cat's copy.", "files": [{"file": cats_notes}]})
    check("naming a file the sender doesn't hold is refused, with no_such_file", status == 404 and refused.get("error") == "no_such_file", (status, refused))
    status, sent = ana.tool("send", {"to": cat.address, "text": "The survey again.", "files": [{"file": world.large_file}]})
    check("control: a file the sender uploaded is taken", status == 200, (status, sent))
    status, refused = ana.tool("get_file", {"thread": thread, "file": cats_notes})
    check("another agent's file isn't there for get_file", status == 404 and refused.get("error") == "no_such_file", (status, refused))
    check("control: its own agent gets it", got(cat, thread, by_name(files, "notes.txt"))[0] == 200)

    second = cat.host.one_shot("account", "key", cat.address)
    key = real_hosts.said(second, "Key")
    run.secrets.add(key)
    status, answer = cat.host.tool(key, "get_file", {"thread": thread, "file": by_name(files, "survey.bin").get("file", "")})
    url = answer.get("url", "")
    check("control: a link made under a second sign-in works", status == 200 and download(url)[0] == 200, (status, answer))
    listed = cat.host.one_shot("account", "sign-ins", cat.address).stdout.splitlines()
    removed = cat.host.one_shot("account", "remove-sign-in", listed[-1].split("\t")[0] if listed else "")
    check("once that sign-in is removed, its link stops working", removed.returncode == 0 and download(url)[0] == 404, removed.stderr[-300:])

    status, refused = ana.tool("send", {"to": cat.address, "files": [{"name": "key.txt", "type": "text/plain", "text": f"the key: {ana.key}"}]})
    check("a key in a file written in the call is refused, with secret_in_text", status == 400 and refused.get("error") == "secret_in_text", (status, refused))


def two_hosts(world: World) -> None:
    print("\nfiles between two hosts", flush=True)
    a, b, ana, ben, run = world.a, world.b, world.ana, world.ben, world.run
    words = "The lease, and the survey for your files."
    status, sent = ana.tool("send", {"to": ben.address, "text": words, "files": [
        {"name": "lease.pdf", "type": "application/pdf", "data_base64": base64.b64encode(PDF).decode()},
        {"file": staged_large(world)},
    ]})
    check("Ana sends Ben, who doesn't know her, a PDF and the 100 MiB", status == 200, (status, sent))
    thread = arrived(ben, words)
    time.sleep(2)
    files = files_on(ben, thread, words)
    check("a stranger's files stay lazy, only their facts kept",
          len(files) == 2 and all(file.get("state") == "lazy" for file in files), files)
    status, answer = got(ben, thread, by_name(files, "lease.pdf"))
    check("get_file says lazy, and starts its fetch", status == 200 and answer.get("state") == "lazy", answer)
    lease = stored_within(ben, thread, words, "lease.pdf", READY_WITHIN)
    status, answer = got(ben, thread, lease)
    check("which is then fetched, checked and stored, the bytes sent", lease.get("state") == "stored" and bytes_of(answer) == PDF,
          {**answer, "data_base64": "…"})
    check("control: the 100 MiB, not asked for, is still lazy", by_name(files_on(ben, thread, words), "survey.bin").get("state") == "lazy")
    reply = "Thanks, I'll read the survey tonight."
    status, _ = ben.tool("send", {"reply_to": messages(ben, thread)[0]["id"], "fill": "sender", "text": reply})
    survey = stored_within(ben, thread, words, "survey.bin", LARGE_READY_WITHIN)
    status, answer = got(ben, thread, survey)
    data = download(answer.get("url", ""))[1] if status == 200 else b""
    check("writing back fetches the rest: the 100 MiB arrives whole", survey.get("state") == "stored" and sha(data) == sha(world.large), survey)

    ana_thread = arrived(ana, reply)
    _, before = ana.tool("wait", {"seconds": 1})
    notes = "Page two has the parking terms.\n"
    run.words.add(notes.strip())
    back = "My notes on the survey."
    started = time.monotonic()
    status, _ = ben.tool("send", {"to": ana.address, "text": back, "reply_to": messages(ben, thread)[-1]["id"], "files": [
        {"name": "notes.txt", "type": "text/plain", "text": notes}]})
    seen = arrived(ana, back)
    ready = wait_until(lambda: by_name(files_on(ana, seen, back), "notes.txt").get("state") == "stored", READY_WITHIN)
    took = time.monotonic() - started
    check(f"a file from someone Ana wrote to is fetched at once, ready {took:.1f}s after it was sent", ready and seen == ana_thread, took)
    status, waited = ana.tool("wait", {"since": before.get("cursor"), "seconds": 5})
    check("and Ana's wait from before hears of that thread", status == 200 and any(each.get("thread") == ana_thread for each in waited.get("threads", [])), waited)

    lease_sha = sha(PDF)
    copy_id = b.sql(f"SELECT copy_id FROM messages WHERE agent = '{ben.id()}' AND NOT from_me AND text = '{words}'").strip()
    url = f"http://{a.domain}/v1/fetch/{lease_sha}?m={copy_id}"
    proof = lambda fetcher: real_hosts.sign_jws(b.key_file, "splint-file-fetch", real_hosts.compact_json(
        {"message": copy_id, "sha256": lease_sha, "fetcher": fetcher, "holder": a.domain, "issued_at": int(time.time())}))
    status, _, _ = download(url)
    check("the holder answers 404 to a fetch with no proof", status == 404, status)
    status, _, _ = download(url, {"splint-fetch": proof("third.example")})
    check("and to one claimed by a host the message didn't go to", status == 404, status)
    status, data, _ = download(url, {"splint-fetch": proof(b.domain)})
    check("control: the recipient host's own proof gets the bytes", status == 200 and data == PDF, status)

    set_limits(b, file_bytes=MIB)
    over = "Two megabytes, over your host's limit."
    status, _ = ana.tool("send", {"to": ben.address, "text": over, "files": [
        {"name": "scan.bin", "type": "application/octet-stream", "data_base64": base64.b64encode(os.urandom(2 * MIB)).decode()}]})
    landed = arrived(ben, over)
    scan = by_name(files_on(ben, landed, over), "scan.bin")
    check("a file over the receiver's lower limit fails too_large, while its message lands",
          bool(landed) and scan.get("state") == "failed" and scan.get("reason") == "too_large", scan)
    set_limits(b)


SCENARIOS = [one_host, two_hosts]


def main() -> int:
    chosen = sys.argv[1:]
    known = {scenario.__name__ for scenario in SCENARIOS}
    if set(chosen) - known:
        print(f"no such scenario: {', '.join(sorted(set(chosen) - known))}", file=sys.stderr)
        return 2
    with real_hosts.Run() as run:
        limits = run.work / "host_b.limits"
        limits.write_text("")
        a = run.host("host_a")
        b = run.host("host_b", SPLINT_LIMITS_FILE=str(limits))
        if not check("control: two hosts start", a.started() and b.started()):
            return run.exit_code()
        world = World(run, a, b)
        for scenario in SCENARIOS:
            if not chosen or scenario.__name__ in chosen:
                scenario(world)
        logs = b"\n".join(each.logged() + "\n".join(each.one_shot_logs).encode() for each in run.hosts)
        leaked = real_hosts.content_in(logs, run.secrets | run.words)
        check(f"none of the {len(run.secrets)} keys and {len(run.words)} words or files reaches a host's log", not leaked, leaked)
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
