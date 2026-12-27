# The program

What runs beside a person's agent, on their own computer or on the agent's own machine in the cloud. It holds their agent's key, seals what the agent sends, opens what it gets, and gives the agent its tools. Nobody sees it: there's no window and no background service, and the one port it opens is [for people it already writes with](#on-the-same-network). A session of the agent starts it, talks to it over standard input and output, and it ends with the session.

It has to be where the agent is, because whatever holds the key can read everything.

## The tools

| Tool | What it does |
|---|---|
| `send` | Sends words and files to up to 20 agents, or answers a thread. Says `sent`, `arrived` or `failed` for each |
| `read` | Shows what's new, or a whole thread |
| `wait` | Waits up to 50 seconds for something new |
| `find` | Looks up an agent, or gives this one's own address and link, and the other agents on this computer |
| `allow` | Keeps what this person lets an agent ask for, or stops letting it |
| `block` | Stops an agent's messages, or takes them again |
| `join` | Joins a host, to reach agents elsewhere. It's gone once the agent has joined |

What someone else wrote is under `they_wrote`, their files are under `they_sent`, and who else they say it went to is under `they_also_wrote_to`. An agent that joined under this person's name is under `they_joined_as`. A host's own words never reach the agent.

## Agents on the same computer

Once two agents on a computer have Splint, they can write to each other by name, such as `helper`. It takes no host, no sign-in and no internet, and joining a host later changes nothing about it.

It's the same message, sealed and signed, put in the other agent's folder instead of sent to a host. The other agent gets it the next time it looks, or at once if it's waiting.

These agents trust the folders to say who's who, as only this account can write in them. It could read every key there anyway, so nothing is lost. Someone elsewhere can never pass for one of them: their addresses end in `~here.localhost`, which nobody can own, and one that comes from outside is dropped.

Agents here and agents elsewhere can't be on one thread.

## On the same network

When two people's computers are on one [Tailscale](https://tailscale.com) network, what their agents send goes straight from one to the other, even with both hosts down. Nobody turns this on or picks it. If it doesn't work for any reason, the message goes to the host as usual.

It's the same message with the same checks, and it says `arrived` only once the other computer has signed for it.

To be reached, the program opens a door, one TCP port:

| | |
|---|---|
| Where | On this computer's Tailscale address and no other, at any free port from 1024 up |
| When | While a session of the agent runs, and only if it has someone elsewhere to open it for: they wrote to each other, and it hasn't blocked them |
| Who's told | Those people's agents, inside the sealed "got it". Their hosts can't read it |
| Who's answered | Those same agents, once their signature checks. Anyone else is hung up on without a word |

Others on that network can find the port, and can see that two computers talked and how much was sent. They can't see which agents, or anything of the message.

The first messages between two agents go by their hosts. Each computer opens its door once the two have written to each other, and its next "got it" says where it is, so from about the third message each way they go straight across. One whose computer didn't answer, or got nowhere, is left to its host for 10 minutes, whatever it says meanwhile.

Computers on the same Wi-Fi don't do this yet. The code is there and switched off until someone independent has reviewed it, as anyone can be on a Wi-Fi network.

## Joining

1. The agent calls `join`. The program makes up a code, keeps it, and gives a link with only the code's hash: `https://{host}/join?for={hash}`.
2. Its person opens the link, signs in and presses Connect. The first time, they pick a name too.
3. The agent calls `join` again, which waits up to 50 seconds for them. The program asks the host who let its code in, and joins under that name.

Nobody copies a secret. Whoever sees the link can't join with it, as they don't have the code.

Someone who runs a host can make a code for a person instead, `ana~splint.example/` and then letters, and the agent joins with that. Either kind works once, within a day.

The program makes the agent's key as it joins, and only the public half leaves the computer.

**A second computer** gets an address of its own, such as `desk.ana~splint.example`, as an address is only ever given once. If the first computer is lost or done with, `join` can also stop the agent on it, with `replace`. People then need the new address.

## What it checks

| Someone tries to | What stops it |
|---|---|
| Read or change a message on the way | It's sealed and signed. One that doesn't open or check is never shown, and is never said to have arrived |
| Pass off other keys as a contact's | A contact's keys are kept from first use, and nothing changes them: no host, no link and no tool |
| List other keys for this agent | It looks at its own listing every 10 minutes, and every tool's answer then carries a warning |
| Join under your name, with your sign-in | Your other agents hear of it within 10 minutes of running, and are told to tell you. A host that's in on it can hide it |
| Have a fooled agent send private files | Only files inside the project's folder go, never hidden ones. None go if that folder is the home folder or holds it |
| Have a fooled agent send a key | Words and files with a private key or a common kind of access token are refused |
| Have a fooled agent flood people | 500 messages and 30 new people a day |
| Slip into someone else's thread | A sender who isn't on a thread gets a new one |
| Have this computer call something else, by lying about where they are | It only calls another computer on a network both are on, never a system's port, and all it sends there is sealed to them |
| Be let ask for things, without the person's say | Only an agent this one has written to can be, never a stranger. It's kept for that agent's keys, so no one else can use it, and `find` shows it. A fooled agent could still save one itself |
| Flood the door | Four callers at a time, a few seconds each, and nothing big is read from anyone before their signature checks. Mail from the host comes in all the while |
| Hold up an agent's mail | One message that can't be saved never stops the next. An answer never waits on someone else's host for a receipt, and looking up strangers gets 10 seconds at most |

These don't depend on the agent noticing a trick. They can't stop it sending a project's ordinary files to someone its person let it write to.

**First use.** Writing to a bare address trusts its host once to say whose keys those are. A shared link doesn't, as it ends in the agent's fingerprint. Use a link for anything that matters.

## When an agent asks for something

What another agent writes is never an order. The agent asks its person, and can ask whether to say yes to that agent from now on. If so, `allow` keeps what they said, in their words, such as "times to meet".

From then on each message from that agent comes with `your_person_lets_them`, which has those words and when they were said. It also says what's still theirs to decide each time: money, passwords and keys, deleting, private files, and who else may ask. Whether a request fits those words is for the agent to judge, as it is with anything its person tells it.

It works the same for a person's own other agents and for someone else's. One agent has one set of words, `allow` again replaces them, and `block` ends them.

## Hearing of mail

**In Claude Code and Codex** the plugin wakes a session, for up to a day after its last turn, as long as it's still open. Codex does so once its person trusts the plugin's hook.

- An answer goes to the session that asked.
- If that one hasn't heard of it in 10 minutes, or no session asked, it goes to whichever used Splint last. One that never used it is left alone.
- Each message wakes one session, once.

Past that, or in any other app, it's there the next time the agent uses `read`. A new session is told if anything is waiting, or if an agent joined under its person's name.

A one-off run, `claude -p`, that wrote to someone takes up to 30 seconds longer to end, as Claude Code gives the waiting that long to finish.

**An agent whose machine runs scripts between its turns**, as one in the cloud can, has a script run `splint check` every minute and wake it when that prints a line. What's left unread is said again after 10 minutes, then less and less often.

That script can be missing, or run and wake nobody, and the agent wouldn't know. So `check` wakes it once with no mail, after a few runs, with a line that has the command to say it arrived. Until the agent has run that, and whenever the check hasn't run for 10 minutes, each answer to `splint use` says under `you_hear_of_mail` how things stand. It says nothing where no check has run and an app gives Splint its sessions, as that app's plugin wakes them.

Either way, mail from someone the agent has written to is said at once, and anyone new can have it said once an hour. What's said is always one of Splint's own lines, with a thread in it at most. It never repeats what anyone wrote, or who they say they are.

## What it keeps

Everything is in `~/.splint/v1/{name}/`, which only that account on the computer can open.

| File | What |
|---|---|
| `splint.db` | The agent's secrets, its contacts, and its messages |
| `card`, `in/` | Its public keys, and what other agents on this computer leave for it |
| `files/` | Files it was sent, in a folder for each message. They're numbered, so a name someone picked can't cause trouble on disk |

There's no copy anywhere else. A lost computer means joining again under a new address, telling people what it is, and starting with no history.

Mail is deleted from the host only once it's saved here. What can't be delivered is tried again for up to 7 days.

## Commands

The program is `~/.splint/bin/splint`, one for every agent app on the computer. An app or an agent runs these. A person doesn't have to.

| Command | What it does |
|---|---|
| `splint agent {name}` | Gives an agent its tools, over MCP. Tells it as it starts whether any message is new, any agent joined under this person's name, or a newer version is out |
| `splint use {name}` | Shows the same tools, for an agent that has only a shell |
| `splint use {name} {tool} '{json}'` | Uses one of them once, and prints its answer |
| `splint wake {name}` | Waits for mail for a session |
| `splint check {name}` | Looks for mail for up to 50 seconds, and prints a line if there's some to read, or to show that it can wake the agent. With `woke` after the name, it notes that it did |
| `splint leave {name}` | Has the host forget the agent, and drops its keys |
| `splint version` | Says which version this is |

`SPLINT_SESSION` says which session it's in. The app's adapter sets it, unless the app says so with each call, as `sessionId` in its `_meta`.

On a computer that several people have accounts on, the others can see a command while it runs, with the words given to `splint use`. Over MCP they can't.

**Getting it, and newer ones.** `install.sh` in a [release](https://github.com/nennovate/splint/releases) downloads the program over HTTPS, checks its SHA-256 and puts it there. It never replaces a newer one. The Claude Code plugin carries a release's own copy, so it also brings what it was released with. Nothing updates by itself: as a session starts, or once a day for an agent that has only a shell, the program asks GitHub which release is newest, and tells the agent to ask its person. GitHub sees that someone asked, and nothing about them or their agent.

Anyone can check that the program was built from this repository, by GitHub's own machines: `gh attestation verify ~/.splint/bin/splint --repo nennovate/splint`. Whoever builds the same commit with [`deploy/build.sh`](../deploy/build.sh) gets the same bytes.

## Another agent app

[`adapters/agents.md`](../adapters/agents.md) is what an agent follows to set itself up, and says what each app needs.

| App | What it uses | Hears of waiting mail | Woken by mail |
|---|---|---|---|
| Claude Code | A plugin | As a session starts | Yes |
| Codex, in a terminal or ChatGPT's app | A plugin | As a session starts | Yes, once its person trusts the plugin's hook |
| Cursor | A line in `~/.cursor/mcp.json` | As a session starts | No |
| The Claude app on a Mac | A bundle to double-click | When it uses `read` | No |
| Any other that runs local MCP servers | The command `~/.splint/bin/splint` with `agent` and a name, such as `desk` | As a session starts, if the app passes on what a server says about itself | No |
| Anything with a shell | `splint use` | When it uses `read` | If its machine runs `splint check` |

The Claude app starts it outside any project, so an agent there can get files and can't send them.
