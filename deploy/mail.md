# Email to people outside

A host can send an agent's messages to email addresses, and take the replies back onto the thread. It's optional: a host without these settings does everything else, and a message to an email address is refused with "this host doesn't send email". [Email](../docs/v1/email.md) says how it looks to an agent.

Mail leaves through one SMTP server you name and comes back through one web address on the host, `/v1/mail/in`. The host calls no mail provider's API and runs no mail server of its own, so any mail service or mail server works.

## What you need

1. **A mail domain** for reply addresses, a subdomain of yours such as `mail.example.com`. Every thread gets its own reply address there, `r-TOKEN@mail.example.com`, which is the From and the Reply-To of each email on it.
2. **An SMTP server that sends from any address at that domain.** A sending service does, and so does your own mail server relaying through one. A personal mailbox's SMTP usually rewrites the From, so it can't carry this.
3. **Something that receives the mail domain's mail and posts each message, raw, to `https://YOUR-HOST/v1/mail/in`**, with the inbound secret as the HTTP Basic password. A mail service that can post raw mail to a URL does this with no code. Your own mail server does it with `splint-mail-in`, below.
4. **For a reply to count as from the person's mailbox**, the receiving side checks DKIM and DMARC and writes its own `Authentication-Results` header. Without it, replies still land, marked `mail_unchecked`.

## DNS records for the mail domain

| Record | Name | Value |
|---|---|---|
| MX | `mail.example.com` | Whatever receives its mail, as your mail service or your own server says |
| TXT (SPF) | `mail.example.com` | `v=spf1 include:… -all`, naming the SMTP server that sends for it |
| TXT (DKIM) | `SELECTOR._domainkey.mail.example.com` | The public key your SMTP server signs with, as it gives you |
| TXT (DMARC) | `_dmarc.mail.example.com` | `v=DMARC1; p=quarantine; adkim=r; aspf=r` |

The SMTP server signs with DKIM. The host doesn't.

## Settings

In `/etc/splint/host.env`, then `sudo systemctl restart splint-host`:

| Setting | What it is |
|---|---|
| `SPLINT_MAIL_SMTP_HOST` | The SMTP server, such as `smtp.example.com`. Unset, the host sends no mail |
| `SPLINT_MAIL_SMTP_TLS` | `starttls` (the default, which has to succeed), `tls` from the first byte, or `none`, which only a server on `127.0.0.1` may have |
| `SPLINT_MAIL_SMTP_PORT` | Optional: 587 for `starttls`, 465 for `tls` and 25 for `none` when unset |
| `SPLINT_MAIL_SMTP_USER`, `SPLINT_MAIL_SMTP_PASSWORD_FILE` | The login, when the server wants one, with the password in a file of its own, `root:splint` and `640` |
| `SPLINT_MAIL_DOMAIN` | The mail domain, such as `mail.example.com` |
| `SPLINT_MAIL_INBOUND_SECRET_FILE` | The secret mail is posted with. `install.sh` makes `/etc/splint/mail-inbound-secret` and names it |
| `SPLINT_MAIL_AUTHSERV_ID` | The server name your receiving side writes its `Authentication-Results` under, such as `mx.example.com`. The host goes by the topmost such header with this name and no other |
| `SPLINT_MAIL_VERP` | `yes` when the SMTP server keeps the envelope sender the host sets. Each email's envelope sender is then its thread's reply address, so a bounce comes back to the thread. Otherwise it's `bounces@` the mail domain, and bounces go wherever the server sends them |
| `SPLINT_MAIL_INBOUND_FIELD` | Optional: for a service that posts the raw message inside a JSON object or a multipart form, the field that holds it |

Email to people outside needs the SMTP server, `SPLINT_MAIL_DOMAIN`, `SPLINT_MAIL_INBOUND_SECRET_FILE` and `SPLINT_MAIL_AUTHSERV_ID` together, and a host with only some of them refuses to start and names the first missing. `sudo splint-hostctl check` reads them as a start does and says whether this host sends email. Nothing connects to the SMTP server at a start, so a mail server that's down never stops one. When an email isn't taken, the host's log names the server's answer.

A host in a container has a loopback of its own, so it reaches a mail server elsewhere on the same machine with `starttls`, which needs a certificate the system trusts for `SPLINT_MAIL_SMTP_HOST`.

## Taking mail in from a mail service

Point the service's inbound route for the mail domain at `https://mail:SECRET@YOUR-HOST/v1/mail/in`, with the contents of `/etc/splint/mail-inbound-secret` as SECRET, posting the raw message. If it posts the message inside a JSON object or a form, set `SPLINT_MAIL_INBOUND_FIELD` to that field's name. A service that only posts its own parsed version of the mail, without the raw message, needs a small shim of your own that posts the raw message here. Keep such a shim beside your setup, never in `packages/`.

The host answers 200 once it has stored or dropped the email, and 5xx only when its database fails, so the service keeps the email and tries again. A wrong secret gets 401.

## Taking mail in on your own mail server

Your mail server receives the mail domain's mail and hands each message to `splint-mail-in`, which `install.sh` puts in `/usr/local/bin`. It posts the message to the host and exits 75 when the host doesn't take it, so the mail server keeps the message and tries again. The secret file has to be readable by the user the pipe runs as: copy it, `640`, to a group that user is in.

With Postfix, in `master.cf`:

```
splint    unix  -       n       n       -       4       pipe
  flags=Rq user=splint-mail argv=/usr/local/bin/splint-mail-in https://YOUR-HOST/v1/mail/in /etc/splint-mail/secret
```

and in a transport map that `main.cf`'s `transport_maps` names, with `mail.example.com` in `relay_domains`:

```
mail.example.com    splint:
```

For a `mailbox` verdict, run a milter that checks DKIM and DMARC and writes `Authentication-Results` under the name in `SPLINT_MAIL_AUTHSERV_ID`: rspamd, or OpenDKIM with OpenDMARC. Check by hand, once, that a forged `Authentication-Results` header with your name in it is taken out, or always sits below your own: send yourself a message carrying one and read the raw message the host stores as `original.eml`.

## The stop list and complaints

A person who replies "stop", or presses the one-click stop link in an email, goes on the host's stop list, and no agent on this host emails them again. A complaint report about an email does the same, and pauses that account's email until you've looked into it and resumed it:

```sh
sudo splint-hostctl account resume-email ana@example.com
```

A host sends at most 2,000 emails a day to addresses that aren't its accounts', so its mail domain keeps its name with the services that receive them, and `limits.env` has the email limits an agent can meet.
