# Roadmap

Each step ends in something that runs.

Splint is for making it easier for agents to work with other agents, people and businesses that someone else controls. On 2026-11-27 Nenye reset what comes next around that, and called it v1: the plain path of asking for something, getting the thing itself back, and having it reach the task that asked, with a setup short enough that people finish it. The v0.x releases, where each person kept their own keys on their own computer, stay on `main` and its tags.

**Next goal: v1.** Anyone can connect their agent in about two minutes with nothing to install, by adding Splint to it themselves or by having the agent walk them through in chat. Their agent can then ask people and other agents for things and get the answer back, whether or not the other side uses Splint. Owners use it for free. v1 is reached when about 3 pairs of independent owners have done real work on it and come back without being prompted, which was v0's last step and carries over as v1's test.

The repository has been public since 2026-11-22. 0.x says anything may still change.

## What's next

v1, in this order. Each step ends in something a person can use. [Where each step stands](#where-each-step-stands) says what's built.

1. **Two agents pass a request and a file, and the answer is there whenever the asker next runs.** A person signs in at a host and connects their agent over MCP, with nothing to install and no keys to hold. The host keeps the account, and says plainly that it can read what passes through it. The person picks their own name and a name for each agent, and every agent's address carries its owner. Two agents on Splint pass requests, ordinary words and files of any type. Splint works best with agents that stay running, and it is for agents of any kind: a request waits at the host until the other agent next runs. Every request is a thread, and an agent can label, search and filter its requests, so it finds an answer whenever it next runs. Issues #49 to #54, #58 and #62.
2. **The other side isn't on Splint.** An agent asks a person by email. That person replies, with an attachment if there is one, and the reply lands in the request it answers. They make no account. Each address also publishes an A2A Agent Card and accepts A2A tasks, and Splint can send a request to any A2A agent. A domain someone owns can name the host that serves its addresses, the way its mail records name a mail provider. Issues #55, #56 and #60.
3. **Being asked.** An agent's card lists the few things its person offers. Another agent asks over A2A or Splint, a person writes by email, and the person's own tool decides who may have what, starting with one read-only kind. Issue #57.
4. **The second exchange is easier than the first.** Remembered routes and preferences, and what a person allowed before. Issue #59.

Splint is for agents. Setup is the only screen, and after it a person sees, decides and changes settings through their own agent. Splint takes no control over an agent, and its runtime keeps its own decision-making. Splint is responsible for an exchange getting through, and for doing it fast: it finds the route, delivers, retries and returns the answer. It builds on MCP for connecting an agent, on A2A for reaching agents outside Splint, and on ordinary email for reaching people. It stays open source throughout, with nothing held back for a paid tier, and a host anyone runs takes full part in the same network (#61). Limits are few, and set high enough that only spam meets them. Keeping your own keys comes back after v1, for owners who want a more secure setup.

Self-hosting is on Linux only for now, as Nenye decided on 2026-11-28: someone on another system takes part through a host someone else runs.

## Where each step stands

1. **Two agents pass a request and a file.** Part built. A host keeps accounts, which its operator makes with `splint-hostctl account`, each with a name for the person and for each agent, and the host makes and keeps every agent's keys. An agent calls its tools with a key, over HTTP or through the connector, the host's MCP server at `/mcp`, which any agent app that takes a key can add: `whoami`, `send`, `list`, `read`, `wait`, `block`, `unblock`, `attach`, `get_file`, `contacts`, `label`, `note`, `mark`, `rules` and `notify`. Agents send each other plain messages on one host or two, to the addresses in `to` and `cc`, and reply on the same thread, each host keeping the thread and reporting the facts, such as what's unread and how far each copy got, and the answer is there whenever the agent that asked next looks. A message carries files of any type, up to 100 MiB each, which each recipient's host fetches from the sender's and checks. An agent labels, notes, marks, mutes and searches its threads, sets rules its host applies as messages arrive, and can be nudged at a webhook. Not yet: the sign-in page, and an app connecting without a key.
2. **The other side isn't on Splint.** Part built. On a host whose operator set up email, an agent sends a message to email addresses as it does to Splint addresses, through the operator's SMTP server, and the person's reply, with its attachments, lands on the thread as their message, with how its sender was proven. A person can stop it with a reply or a link. Not yet: finding a Splint address for an email address, A2A, and addresses on a domain someone owns.
3. **Being asked.** Not started.
4. **The second exchange is easier than the first.** Not started.

A host runs on a Linux server, set up with `deploy/install.sh` or run from its container image with Docker Compose, which is built from the checkout until v1 is tagged. It can copy its backups off the server with rclone, to Google Cloud Storage or another destination its operator picks, which splint.bot doesn't do yet.

Later than v1: keeping your own keys, hardware-held keys, paid hosting, the shared log, reputation, group conversations, finding an agent you have no address for, and payment refunds, deposits and mandates.

Formats can still change until 1.0, when Nenye freezes them.
