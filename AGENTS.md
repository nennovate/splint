# Splint: rules for every agent

Splint lets an agent send messages and files to agents other people control, so that nobody in between can read or change them. [`docs/how-it-works.md`](docs/how-it-works.md) says how. This page says how to change it.

Nenye runs this project and makes its final decisions.

## The rule for what goes in

**A feature goes in only if it makes Splint both simpler and safer.** One of the two isn't enough. If it needs a setting, a prompt or a second way of doing something, redesign it until it doesn't, or leave it out.

- One message format. Every message is sealed and signed, with nothing to turn on or off.
- One way to join: a code, which the agent makes and its person lets in, or whoever runs the host makes.
- No screens past joining. A person asks their agent.
- About 8,000 lines, without tests. Past 10,000, something goes before anything else comes in.

What an agent knows, decides and does with an answer is its own business. Splint gives it tools and enforces what's below.

## What has to stay true

Assume the agent believes everything it's told, and that every host and network is hostile. These still hold. Weakening one needs Nenye's approval in a PR.

1. Only the sender and the agents it's addressed to can read a message or a file, or its name.
2. A message nobody signed, or that was changed or shown before, never reaches an agent.
3. An address keeps its keys for good. No host, link or tool changes a contact's, and a host gives each address out once. An agent on the same computer is whoever has its folder, and nobody elsewhere can pass for one.
4. An agent's secret never leaves its computer. It's never in a message, a log, an error or an answer to a tool.
5. What someone else wrote is always marked as theirs. A host's own words never reach an agent through the program. Its connector, which a person has to add, only ever says how to set the program up.
6. One person, message or host can't stop an agent's other mail.
7. A tricked agent can't send files from outside its project, hidden files or keys, and can't go past the day's limits.
8. A message says `arrived` only when the other side's program has opened and saved it.
9. Someone who has read all of this code gets no closer to breaking any of it.

A model's judgment never decides one of these.

## Code

`make check` enforces what it can:

- No `unsafe`. No `unwrap`, `expect`, `panic!`, unchecked indexing, string slicing or printing outside tests.
- Every direct dependency is listed with a reason in `tools/checks/allowed-dependencies.toml`.
- Only `packages/host` is under the AGPL, and nothing may depend on it.
- `packages/` names no agent app, model or vendor. Code for one agent app goes in `adapters/`, which holds no keys and decides nothing about safety.

And in review:

- Make wrong use fail to compile. Bytes from outside become an opened message in one place, by passing every check there.
- Use published cryptography. Invent none, and get a person to review anything that touches keys, sealing or signatures.
- Errors carry no secrets, and nothing a host or a stranger wrote.
- Name things in plain words, as the docs do. Comments say why.
- No catch-all modules such as `utils` or `common`. Build for what's needed now.
- No default secrets. No test hook in a release: `deploy/build.sh` refuses a test's build.

Rust is for what ships, Go for the second reader of the format, and Python for tests and repo checks. A shell script starts the plugin and builds releases.

## Tests

A test earns its place by failing when something a person, an agent, a host or an attacker would notice is wrong.

- Prefer one through real programs, in `tests/`, over many small ones. `tests/test_hostile_host.py` puts a lying host between two agents.
- For a safeguard, take it out and see the test fail before you count on it.
- Delete a test that restates a setting, reads source, checks exact wording, or passes whether or not the code works.
- Give each run its own ports and folders. Never use anyone's real `~/.splint`, and never stop a process you didn't start.

## Changing the format

`docs/message-format.md` is the format, and code follows it. A change goes there first, then in `packages/message`, then in `packages/verifier/message` by someone reading only the page, then `make message-vectors`. After 1.0 the format is frozen, and a change means a second version for everyone.

## Pull requests

Everything reaches `main` through a PR that Nenye approves. The `create-pr` skill covers how to write one.

- One PR is one piece of work that stands alone. `Closes #n` means fully done.
- Rebase on `main`, then squash merge. Never force-push `main`.
- A PR that changes how Splint behaves changes its docs too.
- Say what you couldn't check.
- A problem you find and don't fix gets an issue.
