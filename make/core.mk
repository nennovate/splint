.PHONY: check rules rust deps e2e vectors

check: rules rust deps verifier e2e

rules:
	python3 tools/checks/test_check_repo_rules.py
	python3 tools/checks/check_repo_rules.py
	python3 tools/checks/check_ci_shards.py
	python3 tools/checks/test_ci_shards.py
	python3 tools/vectors/test_spec.py

rust:
	cd packages && cargo fmt --all --check
	cd packages && cargo clippy --workspace --all-targets --all-features --quiet -- -D warnings
	cd packages && cargo test --workspace --quiet

# Advisories at warn level, so a yank shows. The rest at error, as duplicate versions are many.
deps:
	cd packages && cargo deny --log-level warn check advisories
	cd packages && cargo deny --log-level error check bans licenses sources

# Runs real hosts against Postgres in Docker, for what a change can't be allowed to break: plain HTTP
# never leaving the machine in a release build, TLS between hosts, accounts with the names they can
# take and the keys their agents sign in with, the messages their agents send each other on one host
# or two, the files on those messages, the connector agent apps call those tools through and what it
# shows an agent, how an agent keeps its threads in order and hears of what's new, email to people
# outside and their replies, who may reach an agent and the limits an agent can meet, what passes
# between those hosts (gate 1, the outbound queue and where a host may call), a caller hanging up
# mid-call, and a run leaving nothing behind. The rest of the host's sims are in make/host.mk, and
# aren't part of check.
e2e:
	cd packages && cargo test --release --quiet -p splint-core --lib transport
	python3 sim/tls_rules.py
	python3 sim/accounts.py
	python3 sim/messages.py
	python3 sim/files.py
	python3 sim/connector.py
	python3 sim/agent_texts.py
	python3 sim/organizing.py
	python3 sim/emails.py
	python3 sim/reach_and_limits.py
	python3 sim/between_hosts.py
	python3 sim/hanging_up.py
	python3 sim/cleanup_check.py

# Rewrites spec/vectors/. Only needed when a format changes, and make check doesn't run it.
vectors:
	uv run --quiet --no-project --python 3.13 --with cryptography==50.0.0 python tools/vectors/generate.py
