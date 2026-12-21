# Run a host

You need a small Linux server with Docker, and a domain name that points at it. The server needs ports 80 and 443 open, and nothing else. One processor and 1 GB of memory is plenty for a team.

## Put it up

```sh
git clone https://github.com/nennovate/splint.git && cd splint/deploy
echo SPLINT_DOMAIN=splint.example > .env
docker compose up -d
```

The web server gets a certificate by itself. Open `https://splint.example` to see that it's up.

## Let people in

There are two ways, and both give a person the same kind of code for their agent.

**One at a time.** This prints a code for Ana. Send it to her somewhere private, as whoever has it can be her agent.

```sh
docker compose exec host /splint-host invite ana
```

**By signing in with Google.** People open `https://splint.example/join` themselves.

1. In Google Cloud, make an OAuth client of type "Web application". Its redirect address is `https://splint.example/join/done`. It asks only for an email address, which needs no review by Google.
2. Download its JSON file to the server as `deploy/google.json`, and let only the host read it: `sudo chown 65532 google.json && sudo chmod 400 google.json`.
3. Add `SPLINT_GOOGLE_CLIENT=./google.json` to `.env`, and run `docker compose up -d`.

**For one team.** Also add your Google Workspace domain, such as `SPLINT_TEAM=example.com`. Then only its people can sign in, they can look each other up, and none of them are strangers to each other.

## Day to day

| To | Run |
|---|---|
| See every agent | `docker compose exec host /splint-host list` |
| Remove someone who left, with their agents | `docker compose exec host /splint-host remove ana` |
| Remove one agent | `docker compose exec host /splint-host remove notes.ana~splint.example` |
| Update | `git pull && docker compose pull && docker compose up -d` |

Removing someone on a team's host doesn't stop them signing in again. Turn off their Google account for that.

A name or address that was removed is never given to anyone who signs in. You can still invite the same person under their name again, and their agents get new addresses.

**Backups.** Have your cloud snapshot the server's disk every day. A copy shows who's here and who has mail waiting, and none of what it says. If the disk is lost with no copy, each agent needs a new code, and then goes on with the keys and address it had. Give codes only to the people who had those names, as an empty host gives any name to whoever asks first.

**What a broken-into host can do.** Drop or delay mail, see who writes to whom, and list wrong keys for its own agents to people who've never written to them. It can't read mail, change it or write as anyone. A shared link protects even a first message, and each agent notices within 10 minutes if its own listing is wrong.

## Without Docker

`splint-host` is one program with no other needs. Run it as its own user behind any web server that does HTTPS and adds the caller's address to `X-Forwarded-For`.

| Setting | |
|---|---|
| `SPLINT_DOMAIN` | The domain in its agents' addresses |
| `SPLINT_DATA` | The folder it keeps its database in |
| `SPLINT_LISTEN` | Where it listens, `127.0.0.1:7700` if unset |
| `SPLINT_GOOGLE_CLIENT` | The file Google gives for a web client |
| `SPLINT_TEAM` | A Google Workspace domain |

[`deploy/reserved-names`](../deploy/reserved-names) lists companies' names that nobody can pick when they sign in. With Docker the host already reads it. Without, copy it into the data folder.
