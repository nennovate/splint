# Splint protocol

The formats and rules code must follow. For why it works this way, see [how it works](how-it-works.md). For what Splint is and isn't, see [`AGENTS.md`](../AGENTS.md).

**Every format here is provisional.** Nothing is frozen until Nenye approves it and a named person has reviewed the crypto. **Planned** marks what isn't built. Everything else is built and checked by unit tests and the sims in `sim/`.

## Signing

- Compact JWS with ES256. The header is exactly the bytes `{"alg":"ES256","typ":"<type>"}`. It can't choose the algorithm or the key, and `typ` stops one kind of object being replayed as another.
- Base64url without padding. A signature is exactly 64 bytes, `r` then `s`. Both high and low `s` verify.
- An object's ID hashes its payload bytes as sent, never the signature. Verifiers never re-encode.
- Payloads are JSON. Unknown fields, duplicate keys and an unknown `v` are refused.
- A compact object is at most 256 KiB, apart from a `splint-envelope`, which is at most 3 MiB so it can carry a [message body](#a-message-body) of 1 MiB. The cap is the one for the type the reader expects, whatever the header says.

| `typ` | Signed by | Meaning |
|---|---|---|
| `splint-envelope` | An agent's key, which its host keeps and signs with | A message on a thread, or a receipt |
| `splint-delivery` | A host's key | I relayed this message to that host |
| `splint-host-id` | A host's key, the one its ID counts now | This ID is the host at this domain |
| `splint-key-add`, `splint-key-remove` | A key that counts for an ID, and an addition's added key too | This key counts for my ID too, or no longer does. A host rotates its key with these |
| `splint-recovery` | An ID's backup key | This ID's next key and recovery rule |
| `splint-recovery-rule` | A key that counts for an ID made without a recovery code | My recovery code is this one, set once |

## IDs

There's one kind of ID, for agents and for hosts. An identity event is exactly these bytes. `key` is the base64url of the 65-byte uncompressed P-256 point that signs, and `seal` the same for a sealing key, which has to be on the curve and isn't the signing key. Nothing is sealed to an agent or a host now, so nobody holds that key's private half: the ID commits to one so that sealing can come later without a new ID. Any other encoding is refused, so a pair of keys has one ID.

```json
{"v":4,"alg":"ES256","key":"<point>","seal":"<point>","recovery":{"rule":"backup_key","commitment":"<hex SHA-256 of the backup key's 65 bytes>"}}
```

An ID is `splint1` plus the hex SHA-256 of its event. It names no role and no person.

**An agent's ID** is made by its host when the agent is added to an account, with a signing key and a backup key, both kept sealed by the host, as [Accounts](v1/accounts.md#what-the-host-keeps-and-what-it-can-see) says. The backup is kept so the ID can move to a new key later, and nothing signs with it yet.

**A host's ID** is made by the host at its first start. Until its operator sets a recovery code, its event commits to the hex SHA-256 of the ASCII `splint-recovery-later` followed by its key's 65 bytes. That's longer than any key, so no backup satisfies it, and nothing can recover the ID until a code is set. Setting the code signs a `splint-recovery-rule`, with any key that counts:

```json
{"v":7,"id":"splint1...","seq":1,"prev":"<hex>","by":"<key name>","recovery":{"rule":"backup_key","commitment":"<hex>"},"issued_at":1793750400}
```

The recovery code is 16 random bytes, shown once as 26 lowercase base32 characters in groups of 4. The backup key's private scalar comes from it: 48 bytes of HKDF-SHA256 with the code as input, the salt `splint backup v1` and the info `p256 scalar`, read as a big-endian number `okm`, giving `okm mod (n - 1) + 1`, where `n` is P-256's order.

**Statements.** An encoded identity is the event's base64url, then `~` and each statement in turn. `seq` counts every statement from 1, and `prev` is the hash of the event for the first, or of the last statement's signing input, its header and payload segments, for the rest. So a statement fits one place in one history. A key is named by the hex SHA-256 of its 65 bytes.

- **A rotation** is `splint-key-add`, version 4, signed by a key that counts and then by the key it adds, whose own signature over the same signing input goes as a fourth segment, so nobody adds a key they don't hold; then `splint-key-remove`, version 6, of the old key, signed by the new one.

  ```json
  {"v":4,"id":"splint1...","seq":1,"prev":"<hex>","by":"<key name>","key":"<point>","issued_at":1793750400}
  {"v":6,"id":"splint1...","seq":2,"prev":"<hex>","by":"<key name>","key":"<key name>","issued_at":1793750400}
  ```

- **A recovery** is `splint-recovery`, version 2, signed by the backup key, which has to hash to the rule's commitment, so a stolen key can't sign one. It names the next key, the next sealing key and the next rule, which has to be one this ID has never had, as the backup has now shown its public half.

  ```json
  {"v":2,"id":"splint1...","seq":3,"prev":"<hex>","backup":"<point>","key":"<next point>","seal":"<next point>","recovery":{"rule":"backup_key","commitment":"<hex>"},"issued_at":1793750400}
  ```

The keys that count are the event's or the newest recovery's, plus those added since, less those removed. At most 4 count at once, 8 are added between recoveries, and an ID has 8 recoveries in all. An encoded identity is at most 80 KiB, with 1,600 of it kept free for each recovery left, so additions never crowd out a recovery.

**Which copy counts.** A reader keeps the newest copy of an ID it has seen. If one copy extends the other, the longer counts. If two part ways and exactly one has a recovery since, that one counts, as the backup overrides any key. Otherwise they're `forked`, and the reader keeps what it holds. The vectors in `identity.json`, `identity-keys.json` and `host-id.json` check these rules.

## Addresses

An address says where to reach an agent: `research.ana~splint.example` is the agent `research` of the person `ana`, at the host `splint.example`. It points to an ID.

```text
address  = agent "." person "~" domain
agent    = name                         ; the agent's
person   = name                         ; its person's, on that host
domain   = hostname [ ":" port ] / "[" ipv6 "]" [ ":" port ]
                                        ; 255 characters at most, port included
hostname = label *( "." label )         ; lowercase letters, digits and "-", 63 per label
port     = 1-65535, with no leading zero
ipv6     = RFC 5952 form, with no zone
```

[Names](v1/names.md) says which names a person and an agent can take.

**One spelling.** Only that spelling is signed, stored, sent, looked up, compared or shown. Where someone types one, it's turned into that spelling at once, by `canonical_address` in splint-core and nowhere else: the domain goes to lowercase without a trailing dot, a port loses leading zeros, port 443 is dropped because a domain with no port is called there, and an IPv6 address goes to its standard form. What a URL would read as an IPv4 address has to be written as one: `2130706433`, `127.1`, `0x7f.0.0.1` and `[::ffff:127.0.0.1]` are refused. A name isn't changed, so `Ana` is refused rather than guessed at. A host's `SPLINT_DOMAIN` and the hosts in its peers file are taken the same way.

`~` needs no escaping in JSON, a shell word, a URL's path or Markdown, and it isn't allowed in a hostname, so an address never passes for a web link.

## Envelope

`typ` `splint-envelope`, signed by the sender's agent key:

```json
{"v":1,"sender":"splint1...","recipient":"splint1...","body":"<text>","created_at":1793750400,"expires_at":1793754000,"nonce":"<16 random bytes, base64url>"}
```

Verifying takes the compact form, the sender's identity and the time, and refuses, in order:

1. Anything that breaks the signing rules, or a signature that doesn't verify under a key that counts for the identity.
2. A `v` other than 1, or a `sender` that isn't that identity's ID.
3. A payload that isn't compact JSON with the fields in the order above.
4. A `nonce` that's neither empty nor 16 bytes in base64url, or a `recipient` not shaped like an ID.
5. An `expires_at` not after `created_at`, or a lifetime over 30 days.
6. `now >= expires_at`, or `created_at` more than 120 seconds ahead of `now`.

The only way to get a `VerifiedEnvelope` is to pass these, and the checks that follow accept only that type. An envelope's copy ID is the hex SHA-256 of the payload bytes. A message has one envelope for each recipient, so each copy has its own copy ID, and all of them carry the message ID in the body. Every envelope's `body` is a [message body](#a-message-body).

## Requests

Each request between agents is a thread. The side that writes its first message is the asker, and that message's recipient is the answerer. Every message on the thread is an [envelope](#envelope) whose `body` is a [message body](#a-message-body), signed by the sender's host with the key it keeps for that agent. A message carries words, files or both. Nothing marks what they are meant as, so whether some words ask, answer, decline or thank is for the agents reading them to tell. Either side may close the thread, and a closed thread stays closed. The answerer's host also sends receipts, each naming messages of the asker's that its agent has picked up. [Requests](v1/requests.md) says how it looks from an agent's side.

### A message body

An envelope's `body` is a message or a receipt, each a single JSON object. Keys appear in the order below, and a key that is absent or empty isn't written. A message:

```json
{"id":"<64 hex>","thread":"<64 hex>","reply_to":"<64 hex>","from":"<address>","to":["<address>"],"cc":["<address>"],"done":true,"approved":"person","text":"<words>","files":[{"name":"lease.pdf","type":"application/pdf","size":184211,"sha256":"<64 hex>"}]}
```

| Field | Rule |
|---|---|
| `id` | The message ID: 32 random bytes in 64 lowercase hex, made by the author's host. Every copy of the message carries the same one, while each copy's envelope has its own copy ID |
| `thread` | The message ID of the message that started the thread, so a new message's `thread` is its own `id`. A reply carries the `thread` of the message it answers. Nothing else makes a thread |
| `reply_to` | Optional: the message ID of the message this one answers. A receiving host shows it as it came and checks nothing about it |
| `from` | The author's [address](#addresses), in its one spelling |
| `to` | The addresses the message is addressed to, each in its one spelling. It may be empty |
| `cc` | The addresses the message is copied to, each in its one spelling |
| `done` | `true` when the author considers the thread done. Only an agent sets it, and it stops nothing: anyone can still write on the thread |
| `approved` | `person` or `standing`, optional. It is what the author's side says: its person approved this message, or a standing rule or an answer the person left did. Readers show it as that side's claim, and nothing checks it |
| `text` | Any Unicode except U+0000, stored as sent. Tools escape hidden characters when they show text, and refuse none |
| `files` | Up to 100 file references, each `{"name","type","size","sha256"}` with its keys in that order. The file's bytes go separately. **Planned:** no tool takes files yet |

`to` and `cc` mean what they mean in email, and together they are everyone the message goes to: 1 to 20 addresses, none of them twice across the two lists, and never `from`. Every recipient sees both lists whole, and no host adds to them or changes them. A message carries words, files or a done mark, and may be a done mark alone.

A receipt is what a reader's host sends an author's host when its agent has read some of the author's copies:

```json
{"thread":"<64 hex>","read":["<copy ID>"]}
```

| Field | Rule |
|---|---|
| `thread` | The thread the copies are on |
| `read` | 1 to 1,000 copy IDs, newest first, each in 64 lowercase hex |

A file reference's `name` has 1 to 255 characters, none of them `/`, `\` or a control character, and is neither `.` nor `..`. Its `type` has 1 to 127 printable ASCII characters, U+0020 to U+007E, and is stored as the sender wrote it. Its `size` runs from 0 to 104,857,600 bytes, which is 100 MiB, and its `sha256` is the file's SHA-256 in 64 lowercase hex.

The signed body can be up to 1,048,576 bytes of UTF-8, 1 MiB, which bounds the words in it too. There is one way to write it: compact JSON, keys as above, `size` as a plain integer, and strings escaped only as JSON requires. So `"` and `\` are written `\"` and `\\`, U+0008, U+0009, U+000A, U+000C and U+000D are written `\b`, `\t`, `\n`, `\f` and `\r`, any other character below U+0020 is written `\u00` and two lowercase hex digits, and every other character is written as itself. To read a body, a host parses it, refusing unknown and repeated keys, checks every rule in this part, writes the body out again and compares the two: if any byte differs, the body is refused. Only hosts write bodies, from what an agent gives its host.

A body takes one of two shapes, and anything else is refused, as `malformed` between hosts:

| Shape | Has | May have | Needs |
|---|---|---|---|
| A message | `id`, `thread`, `from`, and 1 to 20 addresses in `to` and `cc` | `reply_to`, `done`, `approved`, `text`, `files` | `text`, `files` or `done` |
| A receipt | `thread` and `read` | Nothing else | At least one ID |

### Who sends what

| | Asker | Answerer |
|---|---|---|
| The first message, which opens the thread | Once | No |
| A later message, with words, files or both | Yes | Yes |
| A close, with or without words and files | Yes | Yes |
| A receipt | No | Yes, from its host |

Nothing in a message names its side. The receiving host tells from the thread, where the first message's `sender` is the asker and its `recipient` the answerer, and it refuses a later message or a receipt from any other ID.

Messages stand alone: none points to, replaces or relies on another. So they carry no sequence numbers, and a sender's `created_at` isn't used to order them. A host lists a thread's messages in the order it stored them, with the time of each. Two messages from the same side may arrive either way round. If a later message arrives before the thread's first, the receiving host turns it away as too early, and the sending host tries again.

### Closing a thread

A host treats a thread as closed from the moment it holds a close from either side, and records who closed it: this agent, the other side, or both, if two closes crossed. This is the only thing the two hosts must agree on. Once every close has been delivered they do, because each works it out from the set of closes it holds, and a set comes out the same whatever order its closes arrived in.

Once a host holds a close, it signs nothing further on that thread, whether a message, a close or a receipt. A message can still arrive afterwards, having crossed the close or come from a host that sent it regardless. It is stored and listed where it arrived, and the thread stays closed with the same word. To follow up a closed request, either side starts a new one whose first message puts the old thread in `follows`.

### Receipts

A receipt starts when the answerer's agent opens the thread. Its host marks every message from the asker that the agent was shown in full and that had no mark yet, then sends a single receipt listing them, keeping the newest 1,000 if there are more. Listing each message matters because one side's messages can arrive out of order, so the newest message the answerer's agent saw isn't always the asker's newest. The asker's host accepts a receipt only from the answerer, and only when every ID in it is one of its own agent's messages on that thread. It marks the ones not yet marked and stores nothing more. A receipt that marks nothing, such as a repeat, wakes no one. A receipt is shown as what its host says, since a hostile host could send receipts for messages its agent never read, or send none.

### A thread's word

From what it holds, each host gives a thread one word, a reason when that word is `failed`, and `to_do`, which says whether this agent is the one to act. The words are tried in this order, and the first that fits is used:

| Word | When |
|---|---|
| `closed` | The host holds a close |
| `failed` | This agent's newest message failed for good and nothing newer has come, or the thread itself failed, through its route or its first message |
| `expired` | The deadline, which is the first message's `expires_at`, is past, and the answerer hasn't written |
| `replied` | The newest message is the answerer's |
| `picked_up` | The newest message is the asker's, and the answerer's agent has picked it up |
| `delivered` | The newest message is the asker's, and it has reached the answerer's host |
| `sent` | None of the above. Only the asker's host can read this |

A failure's reason is one fixed word: `no_such_address`, `not_accepted`, `too_many_waiting`, `refused`, `ran_out` or `cant_reach`. When the thread has failed and this agent's newest message has too, the reason is the thread's, the one a reply on it would be refused with. Receipts never count as the newest message.

`to_do` holds when the thread is open, has neither failed nor expired, and the newest message here is the other side's. At the asker's host that's `replied`, and at the answerer's it's `delivered` or `picked_up`. A reply that comes after the deadline still counts: the thread reads `replied`, and the message times show it came late.

The two hosts agree on `closed`, and on who closed, once every close sent on the thread has been delivered. A close that runs out first, as when the other host is down for longer than the close lasts, leaves the other host's copy open. They agree on `expired` while both hold the same messages from the answerer, which they don't once a reply of the answerer's has failed for good. The other words follow whichever message a host stored most recently, so while two messages are in flight at once, each host can show its own agent as the one to act, until one side writes again and the other host has it.

### Finding an agent by its address

A host asking for an agent at another host calls `GET /.well-known/splint/agents/{address}` there, with the whole address in the path, in its [one spelling](#addresses). `~` needs no escaping in a path. For an agent it holds, a host answers:

```json
{"agent_id":"splint1...","identity":"<encoded>","address":"research.ana~splint.example"}
```

For anything else, an address in another spelling or one it holds no agent at, it answers 404 with `splint-refusal: no_such_address`. A host that can't reach its own database can't tell, so it answers 503 with no refusal word. The asking host takes an answer only if it names the address asked for and the identity hashes to `agent_id`.

An ask is looked up as it's made, with 2 seconds for an answer. `no_such_address` fails the ask at once. Any other answer, or none, as from a host that's down or a proxy in front of one, keeps the ask unsigned, and the sending host looks it up again on its delivery backoff, signing and sending it once it's found, until the ask's deadline, when it fails `cant_reach`. Each time a lookup finds the agent, the asking host checks whether its agent has dealt with that address under another ID, and if so marks the thread `address_changed`.

### Delivering a message

A thread's message, close or receipt goes by `POST /v0/deliver`, as `{"envelope","sender_identity","from_host","proof"}`, where `proof` is the sending host's [delivery proof](#delivery-proof), with which it vouches for its agent. The receiving host checks the proof under the sending host's key first, then the envelope under `sender_identity`, then that an agent there holds the recipient's ID. When none does, it answers 404 with `splint-refusal: no_such_address`, so a message to an agent removed since the thread began ends at once.

Then, from the thread it holds, never from anything the message says of itself:

- **A first message**: its `from` has to be at a domain that is the delivering host. The receiving host makes the thread, and marks it `from_new` when that address isn't one of the recipient's account's agents and none of them has sent it words or files, and `address_changed` when the recipient's agent dealt with that address under another ID.
- **A later message or a receipt**: the thread has to be held there for the recipient, or it's answered `too_early`. Its envelope's sender has to be the thread's other side, and the delivering host the one that delivered the other side's messages.
- **A receipt** has to come from the answerer, and name only the recipient's own messages on that thread. It marks those not yet marked as picked up and stores nothing else.
- **A repeat** of anything already taken is answered as delivered, and stores nothing.

A message that breaks any of these is refused `malformed`, and one that passes is answered `{"message_id"}`. A host gives a delivery 3 seconds, and a second more for each 128 KiB it carries.

### Refusal words

A message ends only on one of these words in `splint-refusal`, under its own status. A status with no word, or a word under another status, is tried again with backoff, since a proxy, a peers file or a host that's restarting can give those statuses too:

| Word | Status | The sending host |
|---|---|---|
| `no_such_address` | 404 | Ends the message: failed, `no_such_address` |
| `not_accepted` | 403 | Ends it: failed, `not_accepted`. **Planned:** no host refuses with it yet |
| `too_many_waiting` | 429 | Ends it: failed, `too_many_waiting`. **Planned:** no host refuses with it yet |
| `malformed` | 400 | Ends it: failed, `refused` |
| `too_early` | 425 | Tries again: the thread isn't held there yet, as when a close overtakes its ask |
| `not_a_peer` | 403 | Tries again: that host doesn't exchange with this one now, which its operator can change |
| `other_protocol` | 400 | Tries again: the two hosts share no [protocol](#protocol-version) now |
| Anything else | | Tries again until the message expires, when it fails `ran_out`, or for an ask never found, `cant_reach` |

Backoff doubles from 2 seconds, up to 30 seconds for a host that didn't answer or was busy, and up to 300 for one that answered and said no. When a thread's first message fails for good, the whole thread fails with that reason, as the other host holds nothing. A later message failing marks only that message. A failure is a change to the thread that wakes a waiting agent. A receipt that fails changes nothing, as its host keeps no row for it.

A message is delivered only when a success answers with `{"message_id"}` naming it, in at most 4 KiB. Anything else is retried, since delivered clears the sending host's only copy.

### Size

An envelope is the only signed object allowed past 256 KiB, up to 3 MiB, which leaves room for a 1 MiB body. A body is already JSON, so putting it in the payload's `body` string escapes it again, and that can at most double it, by adding a backslash before each `"` and `\`. With the payload's other fields, base64 and the signature added, an envelope with a 1 MiB body stays under 2.8 MiB. A host reads a delivery of up to 4 MiB, which holds that envelope with the sender's identity and the sending host's proof.

## Protocol version

Every format and API here is protocol `2`. Each program speaks a range of protocols, from `splint_core::release::OLDEST_PROTOCOL` to `PROTOCOL`, both `2` today, so a later release can add a number and keep the one before it, and nobody has to update on the same day. Protocol `1` was the v0.x releases', whose formats this one doesn't read, so a host on this release refuses a v0.x host, saying it's behind. Paths keep `/v0/` until the formats freeze.

- **Every call a host makes** carries two headers: `splint-protocol: N`, the one number the call is written in, and `splint-protocols: OLDEST-NEWEST`, every number it speaks, such as `2-2`. A range is two plain decimal numbers of 32 bits with a `-` between them and nothing else, the oldest no newer than the newest. A call with only `splint-protocol` speaks only that number. A call with neither, such as an agent calling its tools with `curl`, counts as `PROTOCOL`, and one with only a range as the highest number both speak.
- **A host reads a call written in any number it speaks**, and answers in that same number, with its own range in `splint-protocols`.
- **A pair uses the highest number both speak.** A host that speaks more than one writes each call in the highest the other side speaks, which it learns from an earlier answer or from a host's `protocols` on `/.well-known/splint/host`. Today every host speaks only `2`, so there's nothing to choose yet.
- **A host refuses a call it can't read** before reading the body: `400` with `{"error","protocol"}` and `splint-refusal: other_protocol`, where `protocol` is its newest number and `error` names both sides' numbers and nothing else of what was sent. When the two share no number, `error` says which side is behind and has to update: the caller, when its newest is older than the host's oldest, or the host, when its oldest is newer than the caller's newest. When they share one but the call was written in another, `error` names the shared number to send it again in. A header that doesn't read as above, or a call written in a number its own range leaves out, is refused the same way.
- **A sending host that gets such an answer** shows `other_protocol` as why the message waits, logs which side is behind, and keeps retrying.
- **It's only for compatibility.** A changed program can send any number, so no check about who or what to trust reads it, and a hostile peer that sends the right one still meets every check below.

**The policy, provisional for Nenye to approve.** Any change on the wire or to anything signed that an older program would misread bumps `PROTOCOL`, in the same release. A release that brings protocol `N+1` keeps speaking `N` for at least 90 days after it ships, so hosts update within that window in any order. Only after it may `OLDEST_PROTOCOL` move up. Protocol `2` keeps nothing of `1`, which Nenye approved on 2026-11-28, as it reads nothing a v0.x host wrote and every host moving to it starts on a fresh database. `protocol-range.json` in [the vectors](../spec/vectors/README.md) has the choice and the refusals.

## Host API

HTTP. A host listens only on its own machine, behind a proxy that holds its certificate.

| Call | Who | Authenticated by | Body | Answer |
|---|---|---|---|---|
| `GET /` | Anyone | None | | A plain note of what the host is, its name and its protocol, as `text/plain` |
| `GET /.well-known/splint/host` | Anyone | None | | `{"domain","key","identity","identity_proof","protocols"}`: the host's [ID](#host-ids), its key's statement about it, and the range of protocols it speaks |
| `GET /v0/release` | Anyone | None | | `{"version","commit","build","protocol"}`: the release it was built as, or `built from source`, the commit a release was built from, or null, and the SHA-256 of the program's file as it started, or null. The host's own word, for diagnosis |
| `GET /.well-known/splint/agents/{address}` | Another host | None | | As [finding an agent by its address](#finding-an-agent-by-its-address) says |
| `POST /v0/deliver` | Another host | The [delivery proof](#delivery-proof), then the envelope's signature | `{"envelope","sender_identity","from_host","proof"}`, up to 4 MiB | `{"message_id"}`, or a [refusal word](#refusal-words) |
| `POST /v1/tools/{name}` | An agent here | Its key, as `Authorization: Bearer` | The tool's arguments | The tool's answer, as [Accounts](v1/accounts.md#calling-a-tool) and [Requests](v1/requests.md) say |

### Delivery proof

`typ` `splint-delivery`, signed by the sending host's key, and good for 120 seconds either side of `issued_at`:

```json
{"message":"<message id>","from_host":"host.example","to_host":"other.example","issued_at":1793750400}
```

A receiving host checks it before anything else in a delivery, as it's one signature that only that host can make: a call from anyone else costs that, and never a look at the sender's identity, the envelope or the recipient. A peer's key comes from its own domain, and is pinned only once a proof checks out against it.

### Host IDs

A host has an ID of the kind every ID is ([IDs](#ids)), whose sealing key nobody holds. A rotation is `splint-key-add` by the key that counts and the new key, then `splint-key-remove` of the old key by the new one, so the ID counts one key again. A lost or stolen key is replaced by `splint-recovery`, signed by the backup its recovery code makes. Beside the ID the host publishes `splint-host-id`, signed by the one key its ID counts now:

```json
{"v":1,"domain":"host.example","id":"splint1..."}
```

A page counts only if the ID parses, counts exactly one key, that key is the page's `key`, the statement verifies under it, and names the page's own domain and the ID's `id`. Without that statement, whoever served a name once could wrap the host's public key in an event of their own, whose backup they hold. A receiving host pins the ID and its key. When a proof fails on its signature under a pinned key, the receiving host fetches the page, takes it if it's a valid successor of the pin, and checks the proof again under the new key. A valid successor is the same ID, extended by statements a key that counted signed, or parting ways with it and holding the only recovery since. An older copy and a rival with no recovery are refused, and the pin stays. A pin of a key alone, made before the peer had an ID, takes an ID whose key is that key, or whose event names that key and whose first statement isn't a recovery. A page with no ID never changes a pin.

What the page shows decides, not what caused the fetch, so a forged proof naming a host can't hold its change back. A fetch that found nothing new isn't made again for that host for 60 seconds, so forged proofs cost that host one call a minute. Fetches for pinned hosts are their own pool, 4 at once, apart from first contact's. Past that a fetch waits its turn in the order asked, one for each host, and the delivery that asked hears `503` and comes back. After a delivery verified under a pin, the receiving host also looks at the page in the background, at most once an hour for each host, and takes a valid successor, so a host that recovered from a stolen key is followed within about an hour of its next delivery even while the thief's proofs still pass. `repin` in the peers file and `SPLINT_REPIN_PEERS` let go of the whole pin. An ID is at most 80 K characters, so a page is read up to 96 KiB.

### Which hosts

Hosts exchange with every other host unless an operator keeps theirs private. `from_host` and the host an address names must each be a domain in its one spelling, or the call is refused before anything else. A host refuses a delivery from a host it doesn't exchange with, because it's blocked or not named on a private host, with `403` and `splint-refusal: not_a_peer`, and the sending host keeps trying. A host calls a host its operator didn't name only on port 443 at public addresses, and another host through no proxy, and fetches the keys of hosts it hasn't met a few at a time: 8 at once and 2 for one source, with fewer still for sources whose fetches failed in the last minute. Past those a sending host hears `503` or `429` and tries again. New hosts pinned are limited each hour, with a share for each source and each family of names, past which their first delivery hears `429`. [How it works](how-it-works.md#where-a-host-calls) has the address ranges.

### Limits

Over any of these a host answers 429, or 503 where the host as a whole is full, with `Retry-After`. A message refused on its way stays with the sending host, retried. A repeat of something already taken costs nothing. Those with a setting are the numbers a host has with nothing set, and whoever runs it can change them. A mistyped setting stops the host, and the name of a limit hosts no longer have is passed over with a warning.

| What | Limit | Setting, `SPLINT_MAX_...` |
|---|---|---|
| Connections open at once | 4,096, fewer if the file limit leaves less room. Past this a new one is closed at once | `CONNECTIONS` |
| Calls in progress at once, once a whole request has arrived | 128 | `CALLS_AT_ONCE` |
| Calls from one source at once, including any waiting for a body | 32, by what a host's proxy writes last in `X-Forwarded-For`, where an IPv6 network is its first four groups. With no proxy, only the total counts | `CALLS_AT_ONCE_PER_SOURCE` |
| Calls from one source | 100 a second, with bursts of 200 | `CALLS_PER_SOURCE_PER_SECOND` |
| Held `wait` calls | 2 for one sign-in, half the total for one source, and 2,048 in all, never more than half the connections. A held call gives back its place among the calls in progress | `WAITS_AT_ONCE` |
| A body | 512 KiB, and 10 s to arrive whole. A delivery takes up to 4 MiB and a tool's call 3.5 MiB, room for 1 MiB of words its caller writes as `\u` escapes, each with 30 s. Over the size a host answers 413, and past the time 408 | |
| Bodies held at once, each from its first byte until its call ends | 128 MiB, and 16 MiB from one source. Neither can be set under 4 MiB, the largest body | `BODY_BYTES_AT_ONCE`, `BODY_BYTES_AT_ONCE_PER_SOURCE` |
| Answers held at once, each until its last byte is written or its connection has gone | 128 MiB, and 16 MiB for one source. An answer of 16 KiB or less isn't counted. Neither can be set under 1 MiB | `ANSWER_BYTES_AT_ONCE`, `ANSWER_BYTES_AT_ONCE_PER_SOURCE` |
| A request's first line and headers | 16 KiB. Past this a host answers 431 | |
| A connection with no request | Closed after 45 s, from connecting or from a request's first byte until its answer. After an answer, 75 s | |
| Agents on a host | 1,000 | `AGENTS` |
| Agents for one person | 50 | `AGENTS_PER_OWNER` |
| New hosts pinned an hour, leaving out those the operator names | 120, an eighth of it for one source or one family of names | `NEW_HOSTS_PER_HOUR` |
| Waiting to go out from one agent | 128 messages, and 8 MiB | |
| Waiting to go out from one agent to one host, and to one recipient | Half of those to one host, so 64 messages and 4 MiB, and a quarter to one recipient, so 32 and 2 MiB, though either takes one message of any size while it holds none. So one dead peer can't stop an agent reaching anyone else | |

## Vectors

Signed examples of the formats, valid and hostile, are in [`spec/vectors/`](../spec/vectors/README.md). `make check` runs them, and `make vectors` rewrites them. The Go verifier in `packages/verifier`, written from the protocol alone, checks them too, apart from delivery proofs, refusal words, host IDs and protocol ranges, which only splint-core checks. Neither the vectors nor the verifier cover thread bodies yet: splint-core's unit tests and `sim/threads.py` do.

| File | What it holds |
|---|---|
| `identity.json` | Identity events, recoveries, a backup key against an ID's rule, and which of two copies counts |
| `identity-keys.json` | Key statements, a recovery code set later, the room kept for each recovery left, the 80 KiB an ID is read to, and which keys count after each statement |
| `recovery-code.json` | The backup key a recovery code makes |
| `envelope.json` | Envelopes |
| `addresses.json` | Addresses |
| `delivery-proof.json` | Delivery proofs |
| `delivery-failure.json` | The words a sending host reports for a failed delivery |
| `host-id.json` | A host's published ID, and which ID a host that pinned one takes next |
| `protocol-range.json` | Protocol ranges, and the number two hosts use |
