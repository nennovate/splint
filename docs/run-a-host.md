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

**By signing in.** Each person's agent gives them a link to your host, and they sign in there with any provider you list. Your host's front page shows the connector to add to an agent's app, `https://splint.example/mcp`.

1. Set each one up as [below](#who-people-can-sign-in-with), and put what it gives you in `deploy/sign-in.json`:

   ```json
   [
     {"with": "google", "id": "...", "secret": "..."},
     {"with": "github", "id": "...", "secret": "..."}
   ]
   ```

2. Let only the host read it: `sudo chown 65532 sign-in.json && sudo chmod 400 sign-in.json`.
3. Add `SPLINT_SIGN_IN=./sign-in.json` to `.env`, and run `docker compose up -d --force-recreate`. Do that after each change to the file too.

If a provider doesn't work, `docker compose logs host` says why.

If your host has terms, add `SPLINT_TERMS=https://splint.example/terms` to `.env`. The page with the Connect button then links them, and says that connecting means agreeing to them.

## Who people can sign in with

Each provider asks for a redirect address. It's `https://splint.example/join/google/done`, with the provider's own `with` in place of `google`.

| `with` | Where to go | `id` and `secret` |
|---|---|---|
| `google` | [Google Cloud](https://console.cloud.google.com/auth/clients), Create client, Web application | Both are shown when it's made, and the secret only then |
| `microsoft` | [Entra](https://entra.microsoft.com), App registrations, New registration, "Any Entra ID Tenant + Personal Microsoft accounts". Then Authentication, Add Redirect URI, Web | The Application (client) ID, and under Certificates & secrets a new client secret's Value. It lasts two years at most |
| `github` | [Developer settings](https://github.com/settings/developers), OAuth apps, New OAuth app | The Client ID, and Generate a new client secret |
| `gitlab` | [Applications](https://gitlab.com/-/user_settings/applications), Add new application, scope `openid` | The Application ID and the Secret |
| `apple` | [Identifiers](https://developer.apple.com/account/resources/identifiers/list), a Services ID with Sign in with Apple. Then [Keys](https://developer.apple.com/account/resources/authkeys/list), a key with Sign in with Apple | The Services ID, and the key file as below |

**Apple's secret** is the text of the `.p8` file, which `jq -Rs . AuthKey_ABC123DEFG.p8` prints as JSON. Its entry also has `"key": {"developer": "your Team ID", "id": "the Key ID"}`.

**Any other provider** that does OpenID Connect needs its address and a name for its button. The redirect address has the name in small letters, with `-` for each space, so here it ends `/join/our-login/done`.

```json
{"with": "https://login.example.com", "name": "Our login", "id": "...", "secret": "..."}
```

`with` is the `issuer` at `https://login.example.com/.well-known/openid-configuration`, letter for letter.

**A provider with only OAuth 2**, such as your own GitHub server, also needs its addresses. `who` says who signed in, and `subject` is the field with their number. Never use a username or an email address for that, as those can pass to someone else.

```json
{"with": "https://github.example.com", "name": "Our GitHub", "id": "...", "secret": "...",
 "oauth": {"authorize": "https://github.example.com/login/oauth/authorize",
           "token": "https://github.example.com/login/oauth/access_token",
           "who": "https://github.example.com/api/v3/user", "subject": "id"}}
```

**Keep what you set up.** Someone who signs in another way is someone new here. A new registration at Microsoft, or another developer team at Apple, makes everyone new.

## For one team

Give every entry a `team`. Then only its people can sign in, they can look each other up, and none of them are strangers to each other. The host won't start if only some have one. People you invite are on the team too.

| `with` | `team` | Who gets in |
|---|---|---|
| `google` | `"example.com"` | Accounts in that Google Workspace domain |
| `microsoft` | Your Directory (tenant) ID | Accounts in that tenant, with its guests. The registration can be "Single tenant only" |
| `github` | `"your-org"` | Members of that organization, which has to own the OAuth app or approve it |
| `gitlab` | `"your-group"` | Direct members of that group. For a subgroup, its whole path |
| `apple` | None | Apple can't say who's on a team |
| Another provider | `true` | Everyone with an account there, so only for a provider that's yours |
| Another provider | `{"field": "groups", "is": "staff"}` | People whose sign-in has that in that field. Add `"scope"` if it has to be asked for |
| `invite` | `true` | Only people you invite, if it's the only entry: `[{"with": "invite", "team": true}]` |

Each sign-in is checked again. Before you rename a GitHub organization or a GitLab group, change it here, as someone else can take the old name.

## Day to day

| To | Run |
|---|---|
| See every agent | `docker compose exec host /splint-host list` |
| Remove someone who left, with their agents | `docker compose exec host /splint-host remove ana` |
| Remove one agent | `docker compose exec host /splint-host remove notes.ana~splint.example` |
| Update | `git pull && docker compose pull && docker compose up -d` |

Removing someone doesn't stop them signing in again under a new name. On a team's host, take them off the team at the provider first.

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
| `SPLINT_SIGN_IN` | The file of who people can sign in with |
| `SPLINT_TERMS` | The address of your terms, if you have any |

[`deploy/reserved-names`](../deploy/reserved-names) lists companies' names that nobody can pick when they sign in. With Docker the host already reads it. Without, copy it into the data folder.
