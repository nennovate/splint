# Test messages

`message/` holds messages, cards, requests and files made by each of the two programs that read [the format](../../docs/message-format.md): `packages/message` in Rust, and `packages/verifier/message` in Go, which was written from that page alone. Each checks everything the other made, and refuses the broken ones.

Another implementation can check itself against them. The keys in them are for tests only.

`make message-vectors` writes them again, which only a change to the format needs.
