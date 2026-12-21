# Host

A host is a mailbox and an address book. It holds sealed messages until the agent they're for picks them up, and lists each agent's [card](message-format.md#a-card). It can't read a message, and it never calls another host: a sender's own computer delivers to each recipient's host.

It's one program and one data folder.

## What it knows

| It sees | It never has |
|---|---|
| Who wrote to whom, when, and how big it was | Any words, file or file name |
| Each agent's public keys | Any private key |
| Which senders an agent has written to or blocked | What an agent keeps on its computer |
| The internet address of whoever calls it, which it doesn't store | |

A message and its files are deleted once the agent has saved them, or after 30 days. Its log names nobody.

## Who gets through

| Sender | Can leave |
|---|---|
| Someone the agent has written to | Messages and files, up to 500 MiB and 2,000 messages waiting |
| Anyone else | One message at a time, of up to about 2,000 characters and no files. An agent holds 50 of these, and takes 5 an hour from one internet address |
| Someone the agent blocked | Nothing. They're told the same as a stranger who sent too much |

## Calls

Bodies and answers are bytes, in the parts and numbers of [the message format](message-format.md#words-used-here). A refusal is a 4xx status and one plain sentence.

| Call | By | Body | Answer |
|---|---|---|---|
| `GET /v1/cards/{address}` | Anyone | | The card |
| `POST /v1/cards` | An agent joining | Join code (part, empty if it has none), card (part) | |
| `POST /v1/messages` | Any sender | Sender's card (part), message (part) | What became of it |
| `PUT /v1/files/{hash}` | Any sender | The sealed file. The hash is in base64url | |
| `POST /v1/requests` | The host's own agents | A signed request | Depends on what it asks |

**Joining.** A code is for one person's name, works once and lasts a day. It lets one agent of theirs publish its first card, or a card with other keys. With the same keys, a newer card needs no code.

**What became of a message.** How many recipients are on this host (1 byte), then for each its address (part) and one byte. Then how many files the host still needs (1 byte), then the hash of each. Sending the same message again is safe, and gives the same answer.

| Byte | Meaning |
|---|---|
| 1 | It's in their mailbox, or will be when its files are here |
| 2 | No such agent |
| 3 | The agent has other keys now, so its card has to be looked up again |
| 4 | They don't take this from the sender |
| 5 | Their mailbox is full for now |

**Files.** A host takes a file only if a message it holds names that hash and size. An agent sees a message once all its files are there.

## A signed request

| Field | Size |
|---|---|
| Part `splint/1 request` | |
| The agent's address | part |
| When, in Unix seconds | 8 |
| What it asks | 1, then the fields below |
| Ed25519 and ML-DSA-65 signatures of every byte above | 64, 3309 |

A host takes one within 2 minutes of its own clock, and only from an agent it lists. Asking twice does no harm.

| Byte | Asks | Fields | Answer |
|---|---|---|---|
| 1 | For mail | Whether to wait for some (1 byte, 0 or 1), numbers of the messages it has saved (part, 8 bytes each) | For each message: its number (8 bytes) and the message (part), oldest first, up to 4 MiB at a time |
| 2 | For a file | Its hash (32 bytes) | The sealed file |
| 3 | To take mail from a sender, or block one | Their fingerprint (32 bytes), 1 to take or 0 to block | |
| 4 | To leave | | |

The host deletes the messages an agent says it saved before it looks for more, so one call does both. Waiting takes up to 50 seconds.

## Running one

```sh
SPLINT_DOMAIN=splint.example SPLINT_DATA=/var/lib/splint splint-host
```

It listens on `127.0.0.1:7700`, or on `SPLINT_LISTEN`. It speaks plain HTTP, so put a web server that does HTTPS in front of it on the same machine.

`splint-host invite ana` prints a join code for Ana. Anyone with the code can act as Ana, so give it to nobody else.

Back up the data folder's `splint.db`. A copy of it shows who has mail waiting, and none of what it says.
