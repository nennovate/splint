# Splint protocol

The formats and rules code must follow. For why it works this way, see [how it works](how-it-works.md). For what Splint is and isn't, see [`AGENTS.md`](../AGENTS.md).

**Every format here is provisional.** Nothing is frozen until Nenye approves it and a named person has reviewed the crypto. **Planned** marks what isn't built. Everything else is built and checked by unit tests and the sims in `sim/`.

## Signing

- Compact JWS with ES256. The header is exactly the bytes `{"alg":"ES256","typ":"<type>"}`. It can't choose the algorithm or the key, and `typ` stops one kind of object being replayed as another.
- Base64url without padding. A signature is exactly 64 bytes, `r` then `s`. Both high and low `s` verify.
- An object's ID hashes its payload bytes as sent, never the signature. Verifiers never re-encode.
- Payloads are JSON. Unknown fields, duplicate keys and an unknown `v` are refused.
- A compact object is at most 256 KiB, apart from a `splint-envelope`, which is at most 3 MiB so it can carry a [thread body](#a-thread-body) of 1 MiB. The cap is the one for the type the reader expects, whatever the header says.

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

The only way to get a `VerifiedEnvelope` is to pass these, and the checks that follow accept only that type. `MessageId` is the hex SHA-256 of the payload bytes. Every envelope's `body` is a [thread body](#a-thread-body).

## Requests

Each request between agents is a thread. The side that writes its first message is the asker, and that message's recipient is the answerer. Every message on the thread is an [envelope](#envelope) whose `body` is a thread body, signed by the sender's host with the key it keeps for that agent. A message carries words, files or both. Nothing marks what they are meant as, so whether some words ask, answer, decline or thank is for the agents reading them to tell. Either side may close the thread, and a closed thread stays closed. The answerer's host also sends receipts, each naming messages of the asker's that its agent has picked up. [Requests](v1/requests.md) says how it looks from an agent's side.

### A thread body

A thread body is a single JSON object. Keys appear in the order below, and a key that is absent or empty isn't written:

```json
{"on":"<thread>","from":"<address>","follows":"<thread>","approved":"person","close":true,"picked_up":["<message ID>"],"text":"<words>","files":[{"name":"lease.pdf","type":"application/pdf","size":184211,"sha256":"<64 hex>"}]}
```

| Field | Rule |
|---|---|
| `on` | Which thread, as the `MessageId` of its first message, in 64 lowercase hex. Every body has it except the first message's |
| `from` | The asker's [address](#addresses), in its one spelling. Required on the first message, and refused on any other |
| `follows` | An earlier thread this request follows up, in 64 lowercase hex. Optional on the first message, and refused elsewhere |
| `approved` | `person` or `standing`, optional, and not on a receipt. It is what the sending side says: its person approved this message, or a standing rule or an answer the person left did. Readers show it as that side's claim, and nothing checks it |
| `close` | `true` when the message closes the thread. Refused on the first message and on a receipt |
| `picked_up` | Only on a receipt: 1 to 1,000 `MessageId`s, newest first |
| `text` | Any Unicode except U+0000, stored as sent. Tools escape hidden characters when they show text, and refuse none. Not on a receipt |
| `files` | 1 to 100 file references, each `{"name","type","size","sha256"}` with its keys in that order. The file's bytes go separately. Not on a receipt. **Planned:** no tool takes files yet |

A file reference's `name` has 1 to 255 characters, none of them `/`, `\` or a control character, and is neither `.` nor `..`. Its `type` has 1 to 127 printable ASCII characters, U+0020 to U+007E, and is stored as the sender wrote it. Its `size` runs from 0 to 104,857,600 bytes, which is 100 MiB, and its `sha256` is the file's SHA-256 in 64 lowercase hex.

The signed body can be up to 1,048,576 bytes of UTF-8, 1 MiB. There is one way to write it: compact JSON, keys as above, `size` as a plain integer, and strings escaped only as JSON requires. So `"` and `\` are written `\"` and `\\`, U+0008, U+0009, U+000A, U+000C and U+000D are written `\b`, `\t`, `\n`, `\f` and `\r`, any other character below U+0020 is written `\u00` and two lowercase hex digits, and every other character is written as itself. To read a body, a host parses it, refusing unknown and repeated keys, checks every rule in this part, writes the body out again and compares the two: if any byte differs, the body is refused. Only hosts write bodies, from the words an agent gives its host.

A body takes one of three shapes, and anything else is refused:

| Shape | Has | May have | Needs |
|---|---|---|---|
| The first message | `from` | `follows`, `approved`, `text`, `files` | `text` or `files` |
| A later message | `on` | `approved`, `close`, `text`, `files` | `text`, `files` or `close` |
| A receipt | `on` and `picked_up` | Nothing else | At least one ID |

A first message may not close. If it could, a request could be closed from the moment it opened and would never be counted as waiting, so a stranger could get round a limit on waiting requests by sending as many as they liked.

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

Signed examples of the formats, valid and hostile, are in [`spec/vectors/`](../spec/vectors/README.md). `make check` runs them, and `make vectors` rewrites them. The Go verifier in `packages/verifier`, written from the protocol alone, checks them too. The vectors still hold formats from before protocol 2, which no host reads now, and neither they nor the verifier cover thread bodies yet: splint-core's unit tests and `sim/threads.py` do.

## Typed requests from before protocol 2

The v0.x releases carried typed requests, with terms code checked and steps both owners signed. No host reads or writes them now, and a request between agents is the [thread](#requests) above. The shared vectors, splint-core and the Go verifier still hold those formats, and their tests read the rules below from this page, exactly as the vectors were written from them, so the rules stay here, unchanged, until those formats leave the code. Their links point to parts of this page that are gone.

What a fooled agent could say through each type, worked out by `tools/vectors/request_table.py`:


| Type | Per request | Per contact per day |
|---|---|---|
| `meeting/1` | about **175 bits per request** | about **438 bytes per contact per day** |
| `quote/1` | about **246 bits per request** | about **615 bytes per contact per day** |
| `document/1` | about **105 bits per request** | about **263 bytes per contact per day** |
| `type/1` | about **2701 bits per request** | about **675 bytes per contact per day**, at 2 proposals a day |
| Any agreed type, with `text` off | about **831 bits per request** | about **2076 bytes per contact per day** |

<!-- requests -->
## Interactions

Each one is a chain of signed steps. A step is the `body` of an envelope, so one signature covers sender, recipient, dates and step. An envelope's `MessageId` is the chain link, and the `open` envelope's is the interaction's ID. Parties are the envelope's `sender` and `recipient`, and can't change. The API calls every one a request, a conversation included.

```json
{"step":"open","type":"quote/1@k6mkn6o2j7wes3mhauyvziyaoff3vsdhxarayv5zhongkruiavsa","terms":{"currency":"usd","item":"catering","quantity":40},"deadline":1794096000}
{"step":"open","type":"type/1","schema":{"decline":["fully_booked"],"fixed":["service"],"kind":"request","offer":{"service":{"word":["cut","trim"]},"slots":{"times":{"grid_secs":1800,"max":3}}},"pick":{"start":"slots"},"sign":"both","type":"haircut/1"},"deadline":1794096000}
{"step":"open","deadline":1794096000}
{"step":"counter","request":"7be1...","prev":"c042...","terms":{"quantity":50}}
{"step":"clarify","request":"7be1...","prev":"c042...","reason":"quantity_unclear"}
{"step":"accept","request":"7be1...","prev":"91d0...","pick":{"start":1793926800}}
{"step":"progress","request":"7be1...","prev":"91d0...","status":"pricing"}
{"step":"pause","request":"7be1...","prev":"91d0...","reason":"needs_approval"}
{"step":"resume","request":"7be1...","prev":"91d0..."}
{"step":"deliver","request":"7be1...","prev":"91d0...","result":{"amount_minor":120000,"valid_days":14}}
{"step":"confirm","request":"7be1...","prev":"aa17...","approval":"<splint-approval JWS>"}
{"step":"decline","request":"7be1...","prev":"c042...","reason":"too_small"}
{"step":"say","request":"7be1...","prev":"7be1...","fields":{"text":"Are you around?"},"seen":"c042..."}
{"step":"cancel","request":"7be1...","prev":"7be1..."}
{"step":"received","request":"7be1...","of":"aa17..."}
{"step":"pay_request","request":"7be1...","of":"aa17...","for":"amount_minor","amount":120000,"unit":"usd","reference":"SPL-7BE1A2B3C4D5E6F7","entry":0,"where_paid":"<splint-where-paid JWS>"}
{"step":"payment_received","request":"7be1...","of":"aa17..."}
```

Fields are signed in the order shown, and the fields inside `terms`, `pick`, `result` and `fields` in sorted order, so a step has one encoding. An `open` is `step`, `type`, `schema`, `terms`, `deadline` and then the optional fields: core's plain conversation leaves out `type`, anything but a `type/1` leaves out `schema`, which is the proposed schema in its one encoding, and a type with no `offer`, `type/1` included, leaves out `terms`. A type with no `pick` leaves out `pick`. Optional fields come last, in this order:

| Step | Optional fields |
|---|---|
| `open` | `supersedes`, `approval`, `person_text` |
| `say` | `seen`, `person_text` |
| `decline` | `person_text` |
| `counter` | `approval`, `person_text` |
| `accept`, `deliver` | `approval` |
| `clarify` | `note` (from a guest only), `person_text` |
| `cancel` | `approval` (of a completed request only) |

`supersedes` names one of the 16 latest completed requests, or conversations that grew into this, with this contact, by the date on each one's last step, checked by both Signets. It changes nothing in the old one. `person_text` moves nothing. An `approval` on an `open`, `counter`, `accept` or `deliver` is [the owner's yes to that step](#approvals), which is how it goes at `ask_me`, and a reader checks one wherever it's on.

### States

R is the requester and T the recipient. State is computed by walking the chain, and nobody signs or stores one. `tools/vectors/request_table.py` and a Rust test both read this table. A row counts only for the types its Types column names: `any`, `conversation`, `request`, `terms` (every type but `type/1`), `agreement` (`type/1` alone), `work` (it has a result), `no_work` (no result, and not `type/1`), `no_signers`, `some_signers`, `one_signer` (`sign: requester`) or `two_signers` (`sign: both`).

<!-- transition-table -->
| State | Mover | Step | Types | Needs | Next |
|---|---|---|---|---|---|
| start | requester | `open` | conversation | T is a contact allowed this type | `talking` |
| start | requester | `open` | request | T is a contact allowed this type, or a guest approval | `offered` |
| `talking` | either | `say` | any | The mover has messages left, and it names their own last one, or `open` | `talking` |
| `offered` | not_offerer | `accept` | no_work | Each pick is in the latest offer | `accepted` |
| `offered` | not_offerer | `accept` | work | Each pick is in the latest offer | `working` |
| `offered` | not_offerer | `accept` | agreement | The type proposed is one the mover may agree with them | `completed` |
| `offered` | not_offerer | `counter` | terms | The mover has offers left, and it's not a guest request | `offered` |
| `offered` | not_offerer | `clarify` | terms | | `clarifying` |
| `offered` | not_offerer | `decline` | any | | `declined` |
| `clarifying` | offerer | `counter` | any | The mover has offers left, and it's not a guest request | `offered` |
| `clarifying` | offerer | `decline` | any | | `declined` |
| `working` | recipient | `progress` | any | The word is in the schema, and reports are left | `working` |
| `working` | recipient | `pause` | any | Pauses are left | `paused` |
| `working` | recipient | `clarify` | any | R becomes the offerer, who has to answer | `clarifying` |
| `working` | recipient | `decline` | any | | `declined` |
| `working` | recipient | `deliver` | no_signers | | `completed` |
| `working` | recipient | `deliver` | some_signers | | `delivered` |
| `paused` | recipient | `resume` | any | | `working` |
| `paused` | recipient | `decline` | any | | `declined` |
| `accepted` | requester | `confirm` | two_signers | R's owner approval | `requester_confirmed` |
| `accepted` | requester | `confirm` | one_signer | R's owner approval | `completed` |
| `accepted` | requester | `counter` | any | The mover has offers left, and it's not a guest request | `offered` |
| `accepted` | requester | `decline` | any | | `declined` |
| `delivered` | requester | `confirm` | two_signers | R's owner approval | `requester_confirmed` |
| `delivered` | requester | `confirm` | one_signer | R's owner approval | `completed` |
| `delivered` | requester | `counter` | any | The mover has offers left | `offered` |
| `delivered` | requester | `decline` | any | | `declined` |
| `requester_confirmed` | recipient | `confirm` | any | T's owner approval over the same terms | `completed` |
| `requester_confirmed` | recipient | `counter` | any | The mover has offers left, and it's not a guest request | `offered` |
| `requester_confirmed` | recipient | `decline` | any | | `declined` |
| `talking` | either | `cancel` | any | | `cancelled` |
| `offered` | either | `cancel` | any | | `cancelled` |
| `clarifying` | either | `cancel` | any | | `cancelled` |
| `accepted` | either | `cancel` | any | | `cancelled` |
| `working` | either | `cancel` | any | | `cancelled` |
| `paused` | either | `cancel` | any | | `cancelled` |
| `delivered` | either | `cancel` | any | | `cancelled` |
| `requester_confirmed` | either | `cancel` | any | | `cancelled` |
| `completed` | either | `cancel` | any | The canceller's owner approval | `cancelled` |
<!-- end-transition-table -->

```mermaid
stateDiagram-v2
    [*] --> talking: open (conversation)
    talking --> talking: say
    [*] --> offered: open (request)
    offered --> offered: counter
    offered --> clarifying: clarify
    clarifying --> offered: counter
    offered --> accepted: accept (no result)
    offered --> working: accept (has a result)
    working --> working: progress
    working --> paused: pause
    paused --> working: resume
    working --> clarifying: clarify
    working --> completed: deliver (nobody signs)
    working --> delivered: deliver (an owner signs)
    accepted --> requester_confirmed: confirm (both sign)
    accepted --> completed: confirm (R signs)
    delivered --> requester_confirmed: confirm (both sign)
    delivered --> completed: confirm (R signs)
    requester_confirmed --> completed: confirm
    completed --> cancelled: cancel with an owner's approval
```

`declined` and `cancelled` are final. A `decline` or `cancel` is open from every other state but `talking` and `completed`, as the table shows. Two more states are computed:

- `expired`: any state but `completed`, `declined`, `cancelled` or `disputed` once the reader's own clock passes `deadline` plus the clock tolerance.
- `disputed`: two different steps by one signer on one `prev`, neither a `cancel`, with no `cancel` and no final step an owner signed. It stops and goes to the owner, with no head or version. A `deliver` on a type nobody signs doesn't settle one, because one agent key signing two results is that key misbehaving.

Version is 1 plus the number of `counter` steps. A `counter` keeps what `fixed` names, replaces the rest of the offer, and voids any pick, result, status and approval so far.

In a conversation, each side's `say` names that side's own last message, or the `open` for its first. So neither waits for the other and a crossing isn't a fork. Two on one `prev` from one signer is. Each side's own order is signed. A `say` can also name in `seen` the other side's last `say` its sender had read, which has to be a `say` by the other side that the reader holds, or it's refused as `out_of_turn`, and waits as `unknown_prev` if it hasn't arrived. Signet always fills it in, and an agent has no field for it. So a reply reads after what it answers, and only lines that crossed go by each signer's claimed date, which a view shows as a claim. Only T reports on the work, so a request's `working` state has one mover, and R's way to stop it is `cancel`.

A step carrying an owner's approval copies its dates from it: `created_at` is `issued_at` and `expires_at` is the same. Its nonce is empty, apart from an `open`'s, which is what its approval names. So one approval on one `prev` makes one unsealed `MessageId`. Sealing gives every signing a new one, so a reader keeps at most two copies of one approval: see [Approvals](#approvals). An agent's `cancel` always names the `open`. Only a `cancel` of a completed request names another step, the one that completed it.

A step's `expires_at` is the `deadline`, an hour after the step if that's later, or the approval's if it carries one. A reader checks a step's dates when it first arrives, by its own clock. A step it already holds has its signature re-checked and its dates ignored, so an old chain stays readable. `deadline` is on a whole hour, after the `open` and within two weeks of it. A step dating anything else is refused as `outside_window`, by its own date rather than a reader's clock, so it reads the same at any time.

### Caps

- 3 offers per side per request, counting `open`.
- 8 `progress` reports and 3 `pause` steps per request, whatever its version.
- 160 `say` messages per side per conversation. A longer talk opens a new one that names this one in `supersedes`, which counts as a new interaction like any `open`: a host can't see `supersedes` on a sealed one.
- 3 open requests per contact. An owner's rules can lower it, never raise it. **Planned** (issue 435). How many new interactions a contact may start in a day is `limits.new_requests_per_contact_per_day`, under [Limits](#limits).
- No step that moves an interaction is signed after `deadline`, except a `cancel` of a `completed` request. A `received`, `pay_request` or `payment_received` can be, as none moves it.
- 10 open approvals per agent. `limits.open_approvals`, which can be lower, is how many `open`s can wait for an owner at once, and a held move waits one per request anyway.

Every request's loop passes through a `counter`, so with a final `cancel` the longest possible is **38 steps**, on a type with work and two signers, and a `meeting/1` line is at most **18 steps**. Closing moves are always open. The walk checks both.

### What a reader keeps of a flood

| Step | What a reader keeps |
|---|---|
| A step carrying an owner's approval | Two copies of each approval, never counted. Two show a key used outside Signet, and make a fork. The rest are dropped. Of three or more, which two a reader holds can depend on order, and so can the head of a final `confirm` or `cancel` |
| An agent's `cancel` | The one with the highest `MessageId`. The others are dropped, which isn't a refusal |
| `received` | One per signer and step named. The others are dropped |
| `pay_request` | Three from the payee for each value. The rest are refused as `too_many_steps`, and the reader carries on |
| `payment_received` | One. The others are dropped |
| Forward steps: `say`, `accept`, `counter`, `clarify`, `progress`, `pause`, `resume`, `deliver`, `decline` | The first 192 from each signer. The rest are refused as `too_many_steps`, and the reader carries on |

### Races

A reader's state depends only on which valid steps it holds, never their order. A step is checked against the position its `prev` names, not the reader's head. Of the steps held, the first of these that applies decides:

1. A `cancel` of a completed request that still counts, carrying its owner's approval, or signed by a guest: `cancelled`.
2. A final step that still counts: `completed`. An agent key alone can't undo it with any step, on any `prev`.
3. Any other `cancel`: `cancelled`.
4. Two different steps by one signer on one `prev`: `disputed`, however far the chain has moved on since. A `completed` only a `deliver` made is `disputed` here too.
5. Otherwise the steps form one line, and its last step sets the state. In a conversation, that's whichever line is longest.

A completed request stops counting once R's owner signs a later version. A `counter` or `decline` alone doesn't stop it, or a stolen agent key could undo any result.

A step naming a `prev` the reader doesn't have is refused and not recorded, so it can come again. Signet moves only from its own current state, so after a `cancel` it signs nothing further.

### What Signet does

Signet recomputes state from signed steps on every read, and never saves a state. A background sync takes steps from the inbox whatever the agent is doing:

- A step that applies is saved, then acknowledged, with its `received` queued. No `received` is queued while a request is `disputed`.
- A step a reader drops is cleared, with nothing saved and no `received`.
- A step following one that hasn't arrived stays on the host until that step comes or the envelope expires.
- Anything else is refused with a fixed reason and cleared.

A step Signet signs is saved before it's sent, with checking and signing under one lock. A step it can't save is never sent. A resend has the same payload and `MessageId`. A body that presents itself as a step is treated as one both ways: `POST /v0/send` refuses it, and the inbox never shows it as text.

A contact's agent and owner IDs come from the rules this agent's owner signed, and a host supplies only events that hash to them. Only those contacts can open an interaction, of a type the rules list for them. Those rules count on every later step too: Signet refuses `type_not_allowed` from a contact whose type has been taken away, and won't send for one either, apart from an owner's own decision.

### Delivery is separate from state

| Fact | Evidence | Who can claim it |
|---|---|---|
| `stored`, `relayed`, `quarantined` | The host's report, unsigned | The host, so it may lie |
| `received` | A `received` step | Only the recipient's Signet |
| Request state | The chain | Only the two parties |

`received` is sent once for each chain step Signet verifies and applies, by the side the step was sent to. It doesn't move the head, has no agent-chosen field, and means Signet verified the step, not that the agent read it. One naming a step the reader doesn't hold is dropped. No agent API sends or suppresses it.

Neither side shows a result as settled when it isn't. The side that made the last step shows `completed, other side not proven` until the other's `received` arrives. The other shows `waiting for the other side` until the deadline, then `expired, other side's answer not seen`, and for good, as a finish signed before the deadline is the other side's to keep whether or not it arrives: a `received` shows they hold this side's step, not that they took none after it. Whether the other side's answer was seen is one question, asked of an `expired` or `cancelled` request: from the last step before any `cancel`, could the other side reach `completed` by its own moves alone, in any number of steps of the state table, each signed before the deadline? Only its moves count, as a reader's own Signet holds everything it signed. If it could, the reader shows `other side's answer not seen`. After an expiry, or a `cancel` this side made, that lasts for good, as finishing beats a `cancel` and a finish signed in time is the other side's to keep. A `cancel` the other side made lasts only until that finish can no longer arrive, as an honest Signet signs nothing after its own `cancel`, and shows `completed` if the finish turns up. A finish carrying an owner's yes ends by the deadline. An agent's own finish ends an hour after it from an honest Signet, but a reader holds it only to the 30 days of any envelope.

### Outcome

A bundle of what's already signed, with no new signature:

```json
{
  "v": 1, "request": "7be1...", "result": "completed", "assurance": "owner",
  "terms": {"...": "see approvals"},
  "approvals": {"requester": "<JWS>", "recipient": "<JWS>"},
  "requester_confirm": "<R's confirm envelope>",
  "parties": {
    "requester": {"agent_identity": "<encoded>", "owner_identity": "<encoded>", "binding": "<binding>"},
    "recipient": {"agent_identity": "<encoded>", "owner_identity": "<encoded>", "binding": "<binding>"}
  }
}
```

Each party's binding has to tie that agent to that owner, read back under any key either has had, or the bundle is refused as `wrong_signer`. `assurance` says who stands behind it, and has to be what the type's `sign` asks for, or the bundle is refused. So a verifier needs this, the owner IDs it has pinned, and the type's schema.

| `sign` | `assurance` | Carries | A verifier checks |
|---|---|---|---|
| `both` | `owner` | Both approvals and `requester_confirm` | Both say `approve`, name `confirm`, this request and these exact terms, and each is signed by the owner the terms name, for the agent the terms name. They name the same `version`. T's approval's `prev` is the `MessageId` of `requester_confirm`, which is signed by R's agent key, names this request and the same `prev` as R's approval, is addressed to T's agent, and carries exactly R's approval |
| `requester` | `requester_owner` | R's approval and `requester_confirm` | The same for R, and no recipient approval |
| `none` | `agent` | `deliver`, T's signed step | It's signed by T's agent key, addressed to R's agent, names this request, and carries exactly the terms' `result`. No approvals |

It proves who agreed as of signing, and for `agent`, only that T's agent key said this. It doesn't show that the last step was delivered, that R's owner hasn't since signed a later version, or that no later `cancel` exists, and an export says so. It leaves out lists a pick chose from. A `declined` or `cancelled` result is the signed step itself.

**Planned:** an outcome's `binding` and the invite file, an end to how long Signet keeps a request, and a host checking turn order and caps. There are no hop or depth fields, since a fooled agent would set them.

### Payments

Splint holds no money and nothing that can spend it: no card, bank login, wallet key, payment token or mandate. Money moves on a rail the payer already uses, under that rail's own limits and approvals. What Splint adds, once a request with a price is completed, is that the place to pay is one the payee's owner signed, the amount is the agreed terms', worked out by code on both sides, and the payee's own word that it arrived is on the record. **Provisional** wire format, for Nenye's yes (Nenye decided on 2026-11-14 that v0 lays this groundwork, and that paying always waits for the owner).

**Where I get paid**, signed by the owner key, `typ` `splint-where-paid`, by any key the owner ID holds now:

```json
{"v":1,"owner":"splint1...","places":[{"kind":"payment_page","url":"https://pay.example.com/ben"},{"kind":"lightning","to":"ben@wallet.example"},{"kind":"onchain","chain":"eip155:8453","address":"0xAbC...","asset":"usdc"}],"issued_at":1793750400}
```

- 1 to 4 places, each once, in one encoding: `kind` first, then that kind's fields in the order above. At most 1,536 bytes.
- `payment_page`: an `https://` address of at most 300 characters, of only the characters a URL holds unescaped, on a DNS name with a dot, and with no login before the host. It covers any payment link or page.
- `lightning`: a Lightning address, `name@domain` in lower case, or a BOLT12 offer, `lno1` and bech32's characters, 20 to 600 long. Anything starting `lno1` is read as an offer only, so `lno1x@wallet.example` is neither.
- `onchain`: a chain as CAIP-2 names it, an address as CAIP-10 does, and the asset as a word.
- No bank details: there's no kind for them. Core names no rail's vendor.
- Signet holds the one in force, and puts it on its agent's asks. It's never sent apart from a step, so between sealed agents no host sees it. A newer one replaces it, an older one is refused as a replay, and the owner can take every place away, after which nothing signed before then is taken.

**Asking to be paid.** Once a request is `completed`, the side its type's `paid` names for a value sends `pay_request`, which doesn't move the state. Its agent picks only `entry`, which of its owner's places, and `for`, the value, where the type pays it more than one. Signet fills the rest: `of` is the step that completed it, `amount` the value in the terms that step left standing, `unit` the word its `units` names in the offer, `reference` `SPL-` and the first 16 characters of the request's ID in capitals, for the payer to put on the payment, and `where_paid` the owner's statement. A reader refuses one:

- naming a step it doesn't hold, as `unknown_prev`, so it waits, or one that isn't `completed`, as `out_of_turn`;
- from a side the value isn't paid to, on a link, or where the payer's own owner didn't sign the terms, as `not_payable`: so nobody is asked to pay what their owner never agreed, and a type nobody signs has nothing to ask for;
- whose statement isn't the sender's owner's, or isn't in a shape above, or whose `issued_at` is later than the step's `created_at` plus the 120 seconds' clock tolerance, as `bad_where_paid`, under the key the owner holds now when it arrives, or any key they've had when read back. A statement dated ahead would read as newer than every one its owner really signs later, after a recovery too;
- whose amount, unit or reference isn't what it works out, or whose `entry` isn't in the statement, as `payment_mismatch`;
- from an agent whose owner is a [stand-in](#unconfirmed-owners), as `owner_unconfirmed`, since no owner has signed where one gets paid. Its sending host refuses one sealed, by its outside.

A payer reads the latest ask for each value. A type the payer's owner hasn't approved by name still says who's paid by its labels, which the other agent may have written, so what the payer's owner signed is what binds them: the amount and the direction the [approval](#approvals) showed them.

**That it arrived.** The payee sends `payment_received`, with no fields, once the money is really there on its own rail. It doesn't move the state either. Only this marks a request's payment `received`; there's no step for a payer to say it paid, since that would prove nothing.

A request's view gains `payment`, while it's `completed` and something was said of it: `{"status","you","asks","received_at","about"}`, where `status` is `requested` or `received`, kept apart from `state`, which still says only what was agreed. `you` is `pay` or `are_paid`. Each ask has `value`, `amount`, `unit`, `reference`, `place`, `place_signed_at`, `owner`, `asked_at` and `message_id`, and `origin` `counterparty_untrusted`, as a signed place proves who chose it, not that it's safe to pay. For the payer, an ask has `warnings`, facts its Signet works out: `cant_be_reversed` for Lightning or a chain, `place_changed_recently` where the payee's owner signed it in the last 7 days or it replaced a place asked for before, `place_new` where no ask from that owner that came before this one, on another of the latest 64 requests with them, named it, so asking again at a new place, on the same request or a later one, doesn't vouch for it, and `statement_superseded` where any other ask from that owner among them carried a statement that owner signed later than this one's, as a stolen agent key replaying an old statement would. A statement has no expiry, so a payer whose Signet has seen no newer one from that owner gets no such warning; whether a statement should expire, or an ask be held to a fresh one, is for Nenye to decide. Beside them, `in_words` has each fact in fixed words for a person, in the same order. A record line for an ask whose statement is older than another of that owner's on the same request says their owner has since signed a newer list, and when. `about` is fixed words on what Splint does and doesn't do with a payment. A [readable record](#a-readable-record) has a line for each ask and for the word that it arrived.

A payment step gets no `received`. Paying itself always waits for the payer's owner, on their own rail. A payer's agent must never pay a place it read in anyone's words: a note's `payment_places` in the inbox says whether every place to pay in it is one the sender's owner signed (`their_owner_signed`) or not (`not_their_owners`), by the newest statement this Signet holds from them. It's there only where the words read as a payment detail, and its facts warn `payment_details_not_signed` exactly where it's `not_their_owners`, as both come from one rule.

**Not built:** a refund, a deposit before completion, a Lightning invoice whose payment Signet proves, and carrying a payment mandate or token.

## Approvals

An owner's yes or no, signed by the owner key, `typ` `splint-approval`, carrying the terms by value:

```json
{
  "v": 1,
  "owner": "splint1...", "agent": "splint1...",
  "decision": "approve",
  "operation": "confirm",
  "request": "7be1...", "version": 2, "prev": "aa17...",
  "terms": {
    "type": "quote/1",
    "requester": {"agent": "splint1...", "owner": "splint1..."},
    "recipient": {"agent": "splint1...", "owner": "splint1..."},
    "agreed": {"currency": "usd", "item": "catering", "quantity": 40},
    "result": {"amount_minor": 120000, "valid_days": 14},
    "subject": "Q4 plan", "note": "Link: example.org/q4", "supersedes": null
  },
  "issued_at": 1793750400, "expires_at": 1794355200
}
```

`decision` is `approve` or `deny`. `operation` is `confirm`, `cancel`, `open`, `counter`, `accept`, `deliver` or `offer_to_guest`. `agreed` is the latest offer without any list a pick chose from, plus the pick. `result` is what was delivered, and empty on a type with none. A type's `sign` says whose approval each step needs, so an agent can't sign its way past it: `confirm` is refused on a type that has no signers, and a type that has them can't reach `completed` by `deliver`.

- A verifier rebuilds the terms from the chain as a typed value and compares them. There's no canonical form or hash.
- `prev` makes it single-use. After a `counter`, no earlier approval can be used from there on.
- A reader keeps two steps of one kind carrying an approval whose signed payload has the same SHA-256, however its signature is spelled, and drops the rest, which isn't a refusal. A fresh sealing, or a person's words added, gives a copy a new `MessageId`, but an honest Signet seals each step once. So a second copy shows the agent key was used outside it, and two make the fork that shows it, in any order. On a link, the `open` and its `confirm` carry the same approval, one each. The hash only tells copies apart, and the terms are still compared as a typed value.
- R's owner sets `subject` and `note`. T's approval must carry the same terms exactly. Agents can't set them.
- `expires_at` is no later than the request's `deadline`, except on `cancel`. Signet refuses one that has ended, or that's dated ahead of its clock by more than the tolerance.
- An approve holding words someone couldn't see all of, anywhere in its terms, is refused by a reader as `approval_mismatch` and by `owner-key` before it's signed. That's the characters a `text` field refuses, in a `subject`, a `note`, a field's name or a field's value.

**A yes to a step.** At `ask_me`, an agent's `open`, `counter`, `accept` or `deliver` is held in Signet, unsigned, and its owner is asked. At every level, so is one whose `terms`, as below, would carry currency its schema labels in `paid`, such as a `deliver` with a price, as [Permissions](#permissions) says, unless that side's owner signs the outcome anyway: where the type's `sign` names their side, their own `confirm` waits for them at every level with the final terms in full, so a value doesn't hold the step too, and one yes covers both. A price their agent quotes still goes by `quoted_prices`, `ask_me` still holds every one of these, and so does a value with someone the owner hasn't approved, such as a contact their agent agreed with by itself, which waits at every level as [Agreed contacts](#agreed-contacts) says. Nothing on the wire changes, as no reader needs an approval on such a step. Nenye's call of 2026-11-14, provisional. On a yes, Signet makes the step with the approval on it.

- `operation` names the kind of step, and `terms` what the step leaves standing: `result` as it would be, and `agreed` as above, or for an `open` or `counter` the whole offer including any list. `version` is the version it leaves, `prev` the step it follows, and `subject` and `note` are null. A reader works all of that out and compares it, as for a `confirm`, so a yes to one amount can't send another.
- An `open` has no request or `prev` yet, so both are the hex SHA-256 of its nonce as the envelope spells it, the base64url text, which Signet chooses when the agent asks, and `expires_at` is its `deadline`, which is how it names it. So one yes makes one `open` in a chain. A key outside Signet can still seal it again, which is another request.
- A no is heard only by Signet, as nothing went. It has to name what's held now, and the agent reads it as `owner_said_no`. So does a held move that the owner's own signed step moves the request past, such as a yes or a no to their `confirm` while a `counter` waits, as it never goes.
- One move is held at a time. A later `counter`, `accept` or `deliver` takes its place, and a `decline` or `cancel` ends it, which the move's answer says as `held_dropped` with the held move's kind. The owner's `confirm` or no ends it too, which the agent reads as `owner_said_no`, as above. Any other move, such as `progress`, `say`, `clarify`, `pause` or `resume`, leaves it waiting as it was.
- An owner's answer whose signature verifies but that Signet can't use, as when the agent asked for something else after the owner was shown it, changes nothing, and Signet keeps it on its request while something there still waits on them: the agent reads it as `owner_answer_not_used`, and the owner's device as `not_used` in `GET /v0/owner/requests`, both `{"request","operation","decision","version","why","at"}`. `why` is `changed` where what waits on them now isn't what they signed, `not_now` where Signet couldn't save or send it just then, which refused nothing, and otherwise the refusal's own word, such as `type_not_allowed`. It goes once an answer of theirs is used. Where nothing waits on them any more, the answer went, as one heard twice does, or the request moved on without them, and nothing is kept.

An owner's device reads a typed draft from `GET /v0/owner/approvals`, signs it, and posts it to `POST /v0/owner/approvals`. A draft is computed from the chain: up to one `confirm` or `cancel` per request, and one for a held move if there's one too, each its own yes to its own terms. A yes to one moves the chain, and the other no longer fits. Signet sends the matching step itself: `confirm` for approve, `decline` with `no_reason` for deny, and for a completed request `cancel` for approve and nothing for deny. The agent API has no `confirm` call.

An [owner's page](#owners-page), on the owner's device and never served by a host, works out each draft from signed steps and a held move instead, shows every field, refuses a yes to terms holding hidden characters, and marks words someone chose.

Who signs an owner's approval with nobody there is the owner's [permission level](#permissions). `owner-key auto` signs only what that allows, or the owner's [delegate](#signing-within-limits-while-away) a `confirm` within its caps, and the rest waits for the owner. Neither ever signs a yes to a step the agent asked to send, which only a person gives.
<!-- end-requests -->
