# Test vectors

Signed examples of the formats hosts exchange, valid and hostile, so any implementation can be checked against [the protocol](../../docs/protocol.md). An independent verifier can use these with no Splint code.

**Formats are provisional, so these will change without notice until formats are frozen.**

## Reading a vector

```json
{"name":"expired","status":"checked","case":"hostile","check":"envelope.verify","why":"...","input":{},"expect":{"ok":false,"reason":"expired"}}
```

| Field | Meaning |
|---|---|
| `status` | `checked`: Splint's code runs it in `make check`. `pending`: its code doesn't exist yet. Every vector here is checked |
| `case` | `valid` or `hostile` |
| `check` | What to run on `input` |
| `why` | What the vector shows, for a person reading it |
| `expect` | The result. `reason` is Splint's typed error. Another implementation has to refuse, but can word it differently |
| `issue` | On a pending vector, the issue that builds its code |

Bytes are base64url without padding. `now` is the verifier's clock, in unix seconds. Every key is a published test key, made from a label as `tools/vectors/generate.py` says. `keys.json` lists the ones most vectors use, and a key a vector names that isn't there comes from its label the same way.

## Files

| File | Contract | Checks | Run by |
|---|---|---|---|
| `identity.json` | [IDs](../../docs/protocol.md#ids): an identity event, the key a recovery leaves counting, a backup key against an ID's recovery rule, and which of two copies counts | `identity.parse`, `identity.read`, `identity.check_backup`, `identity.newest` | Rust and Go |
| `identity-keys.json` | [IDs](../../docs/protocol.md#ids): keys an ID adds, each with the added key's own signature, and removes, a recovery code set later, the room kept for each recovery left, the 80 KiB an ID is read to, which keys count after each statement, and which of two copies counts. One envelope, signed under an ID that has a key statement | `identity.keys`, `identity.newest_keys`, `envelope.verify` | Rust and Go |
| `recovery-code.json` | [IDs](../../docs/protocol.md#ids): the backup key a recovery code makes, as shown and as typed back | `recovery_code.backup` | Rust and Go |
| `envelope.json` | [Envelope](../../docs/protocol.md#envelope) | `envelope.verify` | Rust and Go |
| `addresses.json` | [Addresses](../../docs/protocol.md#addresses) | `address.parse` | Rust and Go |
| `delivery-proof.json` | [Delivery proof](../../docs/protocol.md#delivery-proof) | `delivery_proof.verify` | Rust |
| `delivery-failure.json` | [Refusal words](../../docs/protocol.md#refusal-words): the fixed words a sending host reports for a failed delivery | `delivery_failure.parse` | Rust |
| `host-id.json` | [Host IDs](../../docs/protocol.md#host-ids): a host's published ID, and whether a host that pinned one takes another | `host_id.verify`, `host_id.follows` | Rust |
| `protocol-range.json` | [Protocol version](../../docs/protocol.md#protocol-version): the range a program says it speaks in `splint-protocols`, and the number a pair uses, or which side is behind when they share none | `protocol.choose` | Rust |
| `keys.json` | Published test public keys | | |
| `manifest.json` | Hashes of the tool and of every file | | |
| `message/` | [Message format](../../docs/message-format.md): one message with a file, and its receipt, as Splint's code made them and as the Go reader did | Each opens both | Rust and Go |

None of the others cover [message bodies](../../docs/protocol.md#a-message-body) yet: splint-core's unit tests and the sims do. `envelope.verify` checks an envelope's signature and fields and not what its body says, so the bodies in `envelope.json` are plain words.

## What runs them

- `packages/splint-core/src/spec_vectors.rs` runs every checked vector, and fails on any result that differs. Its `CHECKS` list names every check it has code for. A checked vector of any other check fails the run, and so does a pending vector of one of those, so add a check to `CHECKS` when its code lands.
- The Go verifier in `packages/verifier`, written from the protocol alone, runs every checked vector of a check it has, and names the checks it skips. Each check it has must run a valid vector and a hostile one, so a check whose vectors move doesn't stop running unnoticed. `make verifier` runs it.
- `tools/vectors/test_spec.py` checks `manifest.json`, which catches a hand edit and a tool changed since the files were written.

## Regenerating

`make vectors` runs `tools/vectors/generate.py`. Keys come from public labels and signatures are deterministic, so the same inputs give the same files. It needs `uv`, for one Python dependency. `make check` doesn't.

When code lands for a check: add it to `CHECKS` in `spec_vectors.rs`, drop the `issue` argument in the generator, and regenerate.
