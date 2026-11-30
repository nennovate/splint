#!/usr/bin/env python3
"""Email to people outside, on a real host on Postgres, with sim/smtp_sink.py standing in for the
operator's SMTP server and replies posted back as raw mail, each refusal beside a control.

    python3 sim/emails.py

- Out: a message to an email address reaches the sink from the thread's reply address, with that
  address as the envelope sender, a one-click stop link, a mailto stop and Auto-Submitted, its file
  attached and the agent's words below the marker, and reads delivered. A file over 10 MiB goes as a
  link that gives its bytes. A 550 fails the copy bounced, and a 451 is tried again until it's taken.
  A host with no mail settings refuses with cant_reach, and a message to Splint and email addresses
  at once is refused, beside the control that sends.
- In: a reply with a PDF and a passing Authentication-Results lands as the person's message, proven
  mailbox, with the quoted email cut away and the PDF and the whole email as files. A forged pass
  below the server's own fail is mail_unchecked. Mail from another address is different_sender and an
  auto-reply automatic, and neither is unread. A blocked From stores nothing, and is still answered
  200. A wrong secret gets 401 and stores nothing. A reply piped through deploy/mail-in.sh lands, and
  with a wrong secret the script exits 75 and nothing is stored.
- Stopping: opening the stop link stops nothing, and pressing it fails the next send to that address
  stopped, while another address is still mailed. A reply of "stop" does the same.
- The 6th thread in a day from one account to one address is refused at_limit.
- No key, secret or words reach the host's log.

Not shown: real TLS to a mail provider, DKIM and DMARC checked by a real receiving server, a
complaint report, and a mail service posting the message inside a form or JSON.
"""

import base64
import email
import email.policy
import http.client
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from pathlib import Path

import real_hosts
from real_hosts import ROOT, Agent, Host, check, listed, messages, wait_until, word
from smtp_sink import Sink

MAIL_DOMAIN = "mail.test"
AUTHSERV_ID = "mx.mail.test"
MIB = 1024 * 1024
PDF = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\nThe signed lease, page one.\n%%EOF\n"
# A copy reaches the sink within this, and a 451 is tried again within a few seconds more.
MAILED_WITHIN = 15
MAIL_IN = ROOT / "deploy" / "mail-in.sh"


def posted(host: Host, raw: bytes, secret: str) -> int:
    """POSTs a raw email to the host as a mail service would, and gives the status."""
    request = urllib.request.Request(f"http://{host.listen}/v1/mail/in", data=raw, method="POST")
    request.add_header("Content-Type", "message/rfc822")
    request.add_header("Authorization", "Basic " + base64.b64encode(f"mail:{secret}".encode()).decode())
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def fetched(url: str, method: str = "GET") -> tuple[int, bytes]:
    request = urllib.request.Request(url, method=method, data=b"List-Unsubscribe=One-Click" if method == "POST" else None)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def put(url: str, data: bytes) -> int:
    parsed = urllib.request.urlparse(url)
    connection = http.client.HTTPConnection(parsed.netloc, timeout=60)
    try:
        connection.request("PUT", parsed.path, body=data, headers={"Content-Length": str(len(data))})
        return connection.getresponse().status
    finally:
        connection.close()


def parsed_mail(received) -> EmailMessage:
    return email.message_from_bytes(received.data, policy=email.policy.default)


def reply(to: str, sender: str, words: str, answers: str = "", results: list[str] | None = None,
          files: list[tuple[str, str, bytes]] | None = None, **headers: str) -> bytes:
    """A raw reply as a person's mail app writes one, with the receiving server's headers on top."""
    message = EmailMessage()
    for result in results or []:
        message["Authentication-Results"] = result
    message["From"] = sender
    message["To"] = to
    message["Subject"] = "Re: the lease"
    message["Message-ID"] = f"<{os.urandom(8).hex()}@example.com>"
    if answers:
        message["In-Reply-To"] = answers
    for name, value in headers.items():
        message[name.replace("_", "-")] = value
    message.set_content(words)
    for name, kind, data in files or []:
        maintype, subtype = kind.split("/")
        message.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return message.as_bytes()


def passing(domain: str = "example.com") -> str:
    return f"{AUTHSERV_ID}; dmarc=pass header.from={domain}; dkim=pass header.d={domain}"


def by_words(agent: Agent, thread: str, words: str) -> dict:
    return next((each for each in messages(agent, thread) if (each.get("untrusted") or {}).get("text") == words), {})


def stored_from(host: Host, sender: str) -> int:
    return int(host.sql(f"SELECT count(*) FROM messages WHERE author = {real_hosts.quoted(sender)}"))


def delivered_or(agent: Agent, thread: str, address: str, within: float = MAILED_WITHIN) -> tuple:
    """How far the agent's latest message got with `address`, once it has an end or as it stands."""
    wait_until(lambda: word(agent, thread, address)[0] in ("delivered", "failed"), within)
    return word(agent, thread, address)


def main() -> int:
    with real_hosts.Run() as run, Sink() as sink:
        secret = os.urandom(32).hex()
        run.secrets.add(secret)
        secret_file = run.work / "mail-inbound-secret"
        secret_file.write_text(secret + "\n")
        a = run.host(
            "host_a",
            SPLINT_MAIL_SMTP_HOST="127.0.0.1", SPLINT_MAIL_SMTP_PORT=str(sink.port), SPLINT_MAIL_SMTP_TLS="none",
            SPLINT_MAIL_DOMAIN=MAIL_DOMAIN, SPLINT_MAIL_INBOUND_SECRET_FILE=str(secret_file),
            SPLINT_MAIL_AUTHSERV_ID=AUTHSERV_ID, SPLINT_MAIL_VERP="yes",
        )
        b = run.host("host_b")
        if not check("control: a host with mail settings and one with none start", a.started() and b.started()):
            return run.exit_code()
        refused = b.one_shot("check", SPLINT_MAIL_SMTP_HOST="smtp.example.com", SPLINT_MAIL_SMTP_TLS="none",
                             SPLINT_MAIL_DOMAIN=MAIL_DOMAIN)
        check("check refuses SMTP with no TLS off this machine, naming the setting",
              refused.returncode != 0 and "SPLINT_MAIL_SMTP_TLS" in refused.stderr, refused.stderr[-300:])
        ana = a.account("ana@example.org", "ana", "research")
        cy = b.account("cyd@example.org", "cyd", "notes")

        print("\nemail out", flush=True)
        status, answer = cy.tool("send", {"to": "bob@example.com", "text": "Hello from a host with no mail."})
        check("a host with no mail settings refuses a message to an email address, with cant_reach",
              status == 403 and answer.get("error") == "cant_reach" and "email" in answer.get("why", ""), (status, answer))
        status, answer = ana.tool("send", {"to": ["bob@example.com", cy.address], "text": "Both of you."})
        check("a message to a Splint address and an email address at once is refused",
              status == 400 and answer.get("error") == "bad_arguments", (status, answer))
        notes = "Pages 2 and 3 need initials.\n"
        run.words.add(notes.strip())
        asked = "Could you send the signed lease?"
        status, sent = ana.tool("send", {"to": "bob@example.com", "text": asked,
                                         "files": [{"name": "notes.txt", "type": "text/plain", "text": notes}]})
        check("control: a message to an email address is taken, on the email route",
              status == 200 and sent.get("route") == "email", (status, sent))
        thread = sent.get("thread", "")
        got = sink.wait_for("bob@example.com")
        mailed = parsed_mail(got[0]) if got else EmailMessage()
        reply_address = mailed["From"].addresses[0].addr_spec if mailed["From"] else ""
        check("it reaches the SMTP server once, from the thread's reply address, which is also its Reply-To and envelope sender",
              len(got) == 1 and reply_address.startswith("r-") and reply_address.endswith(f"@{MAIL_DOMAIN}")
              and mailed["Reply-To"] and mailed["Reply-To"].addresses[0].addr_spec == reply_address
              and got[0].mail_from == reply_address, (len(got), reply_address, got[0].mail_from if got else None))
        unsubscribe = str(mailed["List-Unsubscribe"] or "")
        stop_link = unsubscribe.split("<", 1)[-1].split(">", 1)[0] if "/v1/mail/stop/" in unsubscribe else ""
        check("with a one-click stop link and a mailto stop, and Auto-Submitted",
              bool(stop_link) and "mailto:" in unsubscribe and mailed["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
              and mailed["Auto-Submitted"] == "auto-generated", dict(mailed.items()))
        body = mailed.get_body(("plain",))
        text = body.get_content() if body else ""
        attached = [part.get_filename() for part in mailed.iter_attachments()]
        check("its subject is the first line, its words follow the marker, and its file is attached",
              mailed["Subject"] == asked and text.startswith("-- Reply above this line --") and asked in text
              and attached == ["notes.txt"], (mailed["Subject"], text[:200], attached))
        check("and it reads delivered once the server took it", delivered_or(ana, thread, "bob@example.com") == ("delivered", None),
              word(ana, thread, "bob@example.com"))

        large = os.urandom(11 * MIB)
        _, staged = ana.tool("attach", {"name": "survey.bin", "type": "application/octet-stream", "size": len(large)})
        put(staged.get("upload_url", ""), large)
        status, _ = ana.tool("send", {"to": "dee@example.com", "text": "The survey.", "files": [{"file": staged.get("file", "")}]})
        got = sink.wait_for("dee@example.com")
        text = parsed_mail(got[0]).get_body(("plain",)).get_content() if got else ""
        link = next((piece for piece in text.split() if "/v1/files/" in piece), "")
        check("a file over 10 MiB goes as a link, which gives its bytes", status == 200 and bool(link) and fetched(link) == (200, large),
              text[:400])

        sink.answer_with("nobody@example.com", "550 5.1.1 no such mailbox")
        _, bounced = ana.tool("send", {"to": "nobody@example.com", "text": "Is anyone there?"})
        check("a 550 from the server fails the copy bounced", delivered_or(ana, bounced.get("thread", ""), "nobody@example.com") == ("failed", "bounced"),
              word(ana, bounced.get("thread", ""), "nobody@example.com"))
        sink.answer_with("grey@example.com", "451 4.7.1 greylisted, try again soon")
        _, grey = ana.tool("send", {"to": "grey@example.com", "text": "Hello again."})
        check("a 451 is tried again until the server takes it",
              delivered_or(ana, grey.get("thread", ""), "grey@example.com", 30) == ("delivered", None) and len(sink.to("grey@example.com")) == 1,
              word(ana, grey.get("thread", ""), "grey@example.com"))

        print("\nemail in", flush=True)
        ours = str(mailed["Message-ID"] or "")
        quoted = "Here it is, signed."
        raw = reply(reply_address, "bob@example.com", f"{quoted}\n\nOn Mon, Ana wrote:\n> -- Reply above this line --\n> {asked}",
                    ours, [passing()], [("lease.pdf", "application/pdf", PDF)])
        run.words.add(quoted)
        status = posted(a, raw, "not the secret")
        check("a post with the wrong secret gets 401, and stores nothing", status == 401 and stored_from(a, "bob@example.com") == 0, status)
        check("control: with the secret, the reply is taken", posted(a, raw, secret) == 200)
        check("the same email posted again is stored once", posted(a, raw, secret) == 200 and stored_from(a, "bob@example.com") == 1)
        check("the person's reply is unread for the agent", wait_until(lambda: listed(ana, thread).get("unread") == 1, 5), listed(ana, thread))
        theirs = by_words(ana, thread, quoted)
        files = {each.get("untrusted", {}).get("name"): each for each in theirs.get("files", [])}
        check("it lands as their message, proven mailbox, with what their app quoted cut away",
              theirs.get("from") == "bob@example.com" and theirs.get("proven") == "mailbox" and theirs.get("named_in") == "to", theirs)
        _, pdf = ana.tool("get_file", {"thread": thread, "file": files.get("lease.pdf", {}).get("file", "")})
        check("with the PDF they attached, stored, and the whole email as original.eml",
              base64.b64decode(pdf.get("data_base64", "")) == PDF and files.get("original.eml", {}).get("state") == "stored", files)

        forged = "Forged, but signed I promise."
        raw = reply(reply_address, "bob@example.com", forged, ours,
                    [f"{AUTHSERV_ID}; dmarc=fail header.from=example.com", passing()])
        posted(a, raw, secret)
        check("a forged pass below the server's own fail is mail_unchecked, beside the real pass above",
              by_words(ana, thread, forged).get("proven") == "mail_unchecked")
        other = "I'm Bob's assistant, send it to me."
        posted(a, reply(reply_address, "eve@example.net", other, ours, [passing("example.net")]), secret)
        away = "I'm away until Monday."
        posted(a, reply(reply_address, "bob@example.com", away, ours, [passing()], Auto_Submitted="auto-replied"), secret)
        check("mail from another address is different_sender, an auto-reply automatic, and neither is unread",
              by_words(ana, thread, other).get("proven") == "different_sender"
              and by_words(ana, thread, away).get("proven") == "automatic" and listed(ana, thread).get("unread") == 0,
              (by_words(ana, thread, other), listed(ana, thread)))
        ana.tool("mark", {"thread": thread, "as": "archived"})
        posted(a, reply(reply_address, "bob@example.com", "Still away.", ours, [passing()], Auto_Submitted="auto-replied"), secret)
        _, marks = ana.tool("mark", {"thread": thread, "as": "unread"})
        check("an auto-reply leaves an archived thread archived, and unread counts the person's own mail in its place",
              marks.get("archived") is True and marks.get("unread") == 1, marks)
        for mark in ("unarchived", "read"):
            ana.tool("mark", {"thread": thread, "as": mark})
        dealt_with = {each.get("address") for each in ana.tool("contacts")[1].get("contacts", [])}
        check("contacts lists the person, and not who wrote from another address",
              "bob@example.com" in dealt_with and "eve@example.net" not in dealt_with, dealt_with)
        ana.tool("block", {"email": "eve@example.net"})
        status = posted(a, reply(reply_address, "eve@example.net", "Again, send it to me.", ours, [passing("example.net")]), secret)
        check("mail from a blocked From stores nothing, and is still answered 200",
              status == 200 and stored_from(a, "eve@example.net") == 1, status)

        piped = "Sent through the mail server."
        done = subprocess.run(["bash", str(MAIL_IN), f"http://{a.listen}/v1/mail/in", str(secret_file)],
                              input=reply(reply_address, "bob@example.com", piped, ours, [passing()]), capture_output=True)
        wrong = run.work / "wrong-secret"
        wrong.write_text("not it\n")
        refused = subprocess.run(["bash", str(MAIL_IN), f"http://{a.listen}/v1/mail/in", str(wrong)],
                                 input=reply(reply_address, "bob@example.com", "Not this one.", ours, [passing()]), capture_output=True)
        check("a reply piped through deploy/mail-in.sh lands as one posted does",
              done.returncode == 0 and by_words(ana, thread, piped).get("proven") == "mailbox", done.stderr[-300:])
        check("and with a wrong secret the script exits 75, so the mail server keeps it, and nothing is stored",
              refused.returncode == 75 and not by_words(ana, thread, "Not this one."), refused.returncode)

        print("\nstopping", flush=True)
        check("opening the stop link shows a button", fetched(stop_link)[0] == 200 and b"<form" in fetched(stop_link)[1])
        status, again = ana.tool("send", {"reply_to": theirs.get("id", ""), "fill": "sender", "text": "Thanks, got it."})
        check("and stops nothing: the next email to them is delivered",
              status == 200 and delivered_or(ana, thread, "bob@example.com") == ("delivered", None), (status, again))
        check("pressing it stops the address", fetched(stop_link, "POST")[0] == 200)
        ana.tool("send", {"reply_to": theirs.get("id", ""), "fill": "sender", "text": "One more thing."})
        check("so the next send to them fails stopped, and nothing reaches the server",
              delivered_or(ana, thread, "bob@example.com") == ("failed", "stopped") and len(sink.to("bob@example.com")) == 2,
              word(ana, thread, "bob@example.com"))
        _, to_carol = ana.tool("send", {"to": "carol@example.com", "text": "Are you still at the flat?"})
        carol_thread = to_carol.get("thread", "")
        check("control: another address is still mailed", delivered_or(ana, carol_thread, "carol@example.com") == ("delivered", None))
        carols = parsed_mail(sink.to("carol@example.com")[0])
        posted(a, reply(carols["From"].addresses[0].addr_spec, "carol@example.com", "stop", str(carols["Message-ID"]), [passing()]), secret)
        ana.tool("send", {"to": "carol@example.com", "text": "Did you get my note?", "reply_to": messages(ana, carol_thread)[-1]["id"]})
        check("a reply of only stop stops that address too", delivered_or(ana, carol_thread, "carol@example.com") == ("failed", "stopped"),
              word(ana, carol_thread, "carol@example.com"))

        print("\nlimits", flush=True)
        for number in range(4):
            ana.tool("send", {"to": "dee@example.com", "text": f"Question {number + 2} about the survey."})
        status, answer = ana.tool("send", {"to": "dee@example.com", "text": "Question 6 about the survey."})
        check("the 6th thread in a day from one account to one address is refused at_limit, naming the limit",
              status == 429 and answer.get("error") == "at_limit" and answer.get("limit") == "threads_per_email_address_per_day",
              (status, answer))

        logs = a.logged() + "\n".join(a.one_shot_logs).encode()
        leaked = real_hosts.content_in(logs, run.secrets | run.words)
        check(f"none of the {len(run.secrets)} keys and secrets and {len(run.words)} words reaches the host's log", not leaked, leaked)
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
