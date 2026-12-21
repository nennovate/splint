# Message format

What two agents send each other, byte for byte. A host carries it and can't read it, and on one network it can also go [straight to the other computer](#straight-to-their-computer).

Splint has one format, with no options: every message is sealed, and every message is signed. If the maths ever has to change, that's `splint/2`, for everyone.

## Words used here

- **Part:** a 4-byte length, then that many bytes. Text is UTF-8. Every number is big-endian.
- **Derive(secret, label):** HMAC-SHA256 with `secret` as the key and `label` as the message.
- **Address:** `agent.person~domain`, such as `research.ana~splint.example`, in lowercase. Always both names, never a port.

A reader refuses anything that isn't exactly this: a wrong length, an unknown value or a byte left over.

## An agent's keys

An agent has one secret, 32 random bytes, which never leaves its computer. Its three private keys come from it:

| Key | Seed | For |
|---|---|---|
| Ed25519 | Derive(secret, `splint/1 ed25519`) | Signing |
| ML-DSA-65 | Derive(secret, `splint/1 ml-dsa-65`) | Signing |
| X-Wing | Derive(secret, `splint/1 x-wing`) | Opening what's sealed to it |

X-Wing is X25519 and ML-KEM-768 in one. Someone has to break both kinds of maths to open a message, and both to forge one.

**Fingerprint:** SHA-256 of the part `splint/1 agent`, the Ed25519 public key and the ML-DSA-65 public key. A shared link ends in it, so whoever follows the link needs no host's word for whose key it is.

## A card

What a host's address book lists for an agent. The agent signs it, so a host can't change it.

| Field | Size |
|---|---|
| Part `splint/1 card` | |
| Address | part |
| When it was made, in Unix seconds | 8 |
| Ed25519, ML-DSA-65 and X-Wing public keys | 32, 1952 and 1216 |
| Ed25519 and ML-DSA-65 signatures of every byte above | 64 and 3309 |

## A message

| Field | Size | |
|---|---|---|
| Part `splint/1 message` | | |
| ID | 16 | Random. The same ID from the same sender is the same message |
| Sent, in Unix seconds | 8 | |
| Sender's address and fingerprint | part, 32 | |
| How many recipients | 1 | 1 to 20, each once |
| For each: address, fingerprint, sealed key | part, 32, 1168 | |
| How many files | 1 | Up to 20, each once |
| For each: hash, size before sealing | 32, 8 | Up to 25 MiB |
| Commitment | 32 | |
| Sealed body | part | |
| Ed25519 and ML-DSA-65 signatures of every byte above | 64, 3309 | |

No message is longer than 300 KiB. A host reads everything here but the sealed keys and the body. The files are listed so that it can hold a message until they've all arrived, and delete them with it.

**Sealing**

1. Make a new random 32-byte message secret.
2. Commitment: Derive(message secret, `splint/1 commitment`). It stops a sender giving two people keys that open one message to different words.
3. Sealed key, for each recipient: the message secret, sealed with HPKE (RFC 9180) to their X-Wing key with HKDF-SHA256 and AES-256-GCM, in base mode, with no associated data. `info` is the part `splint/1 key`, then the message's bytes from its start to the sender's fingerprint, then this recipient's address part and fingerprint. It's 1120 bytes of X-Wing, then 48 sealed.
4. Sealed body: AES-256-GCM with key Derive(message secret, `splint/1 body`) and a nonce of 12 zero bytes, as each key is used once. The associated data is the message's bytes from its start to the commitment.

**Opening,** in this order, stopping at the first that fails:

1. The bytes are a message, sent no more than 30 days ago and no more than 2 minutes ahead.
2. The sender's address and fingerprint are those of the card the reader holds for them.
3. Both signatures check.
4. One recipient is the reader, by address and fingerprint, and the sealed key opens.
5. The commitment matches, the body opens, and it's laid out as [below](#the-body).

## The body

One byte says which kind it is.

| Kind | Fields |
|---|---|
| `1`, words | Thread (16 bytes), text (part, up to 256 KiB), then the name (part) and key (32 bytes) of each file listed above, in the same order |
| `2`, got it | The ID of the message that arrived (16 bytes), how many places follow (1 byte, up to 4), then each place: an IPv6 address (16 bytes) and a TCP port (2 bytes). It lists no files |

Then zero bytes, as few as make the whole length a multiple of 256, so a host can't tell a short note from a receipt. The first message of a thread picks a random thread ID, and answers carry the same one. A receipt is never sent for a receipt.

**Places** are where the receipt's sender can be reached [straight](#straight-to-their-computer), as of the time it was sent. It gives them only to someone it has written to and heard from before, and anyone else gets none. An IPv4 address is written as `::ffff:a.b.c.d`, and is that IPv4 address again to a reader. There's no room for a zone, so a link-local address isn't one to give. A port is never 0, so a count that's too high can't pass off padding as a place. Nothing else about a place is checked here, and the program decides [which it will call](program.md#on-the-same-network). The latest receipt's places are the ones that count, even when it has none.

## A file

A file is sealed apart from the message and stored under its hash.

- Sealed: AES-256-GCM with a new random key, a nonce of 12 zero bytes and the associated data `splint/1 file`. Up to 25 MiB before sealing.
- Hash: SHA-256 of the sealed bytes.
- Name: 1 to 255 bytes, with no `/`, `\`, control or direction-changing characters, and no dot at the start. So a file can only land in the folder it's saved to, and can't look like another type.

## Straight to their computer

A sender can take a message to its recipient's own computer, at a place their last receipt gave, over TCP. It's the same message a host would get, so everything above still holds. Both have to have written to the other already.

**A cover** is the whole message sealed once more, so the network sees no address, fingerprint or hash. It's sealed with HPKE as a sealed key is, to the recipient's X-Wing key, with no associated data. `info` is the part `splint/1 direct`, then the recipient's address part and fingerprint. It's 1120 bytes of X-Wing, then the message sealed, which adds 16. Anyone can make one, so it says nothing of who did.

One connection carries one message:

| | Who | Sends |
|---|---|---|
| 1 | Sender | The message, in a cover to the recipient (part) |
| 2 | Recipient | The byte 1 to be sent the files, or the byte 0 if there are none |
| 3 | Sender | After a 1, every sealed file in the order listed, with nothing between them. Each is 16 bytes longer than its size before sealing |
| 4 | Recipient | A receipt for the message, in a cover to the sender (part) |
| 5 | Sender | The receipt's own ID, not the one it's for (16 bytes) |

- The recipient takes off the cover, looks up the card it holds for the sender named in the message, and opens the message in the order [above](#a-message), before it reads or says anything more. If any step fails, the two haven't each written to the other, or it has the message already, it closes without a word. The receipt for one it has goes by the host.
- It sends the receipt only once the message and its files are saved.
- Only someone who opened the receipt can know its ID. Without step 5, the recipient sends the receipt by the host as well.
- The message arrived only if the receipt opens and is for that message. After anything else the sender takes it to the host, and a recipient that has it already drops it.
