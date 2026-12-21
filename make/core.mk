.PHONY: check rules rust deps verifier computers message-vectors

check: rules rust deps verifier computers

rules:
	python3 tools/checks/test_check_repo_rules.py
	python3 tools/checks/check_repo_rules.py

rust:
	cd packages && cargo fmt --all --check
	cd packages && cargo clippy --workspace --all-targets --all-features --quiet -- -D warnings
	cd packages && cargo test --workspace --quiet

# Advisories at warn level, so a yank shows. The rest at error, as duplicate versions are many.
deps:
	cd packages && cargo deny --log-level warn check advisories
	cd packages && cargo deny --log-level error check bans licenses sources

# Rewrites spec/vectors/message/, each maker its own file. Only needed when the message format changes.
message-vectors:
	cd packages && cargo test --quiet -p splint-message -- --ignored write
	cd packages/verifier && go test -count=1 ./message -write

# The second reader of the message format, written in Go from docs/message-format.md alone.
verifier:
	cd packages/verifier && test -z "$$(gofmt -l message)"
	cd packages/verifier && go vet ./message && go test -count=1 ./message

# Real hosts and real programs on this machine, with an honest host and a hostile one.
computers:
	python3 tests/run.py
