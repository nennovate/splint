.PHONY: check rules rust deps e2e vectors

check: rules rust deps verifier e2e test-adapter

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

# Runs real hosts and Signets against Postgres in Docker, for what a change to v1 can't be allowed to
# break: two hosts passing signed steps over TLS, refusing forged and replayed ones, holding what waits
# and delivering it, an approval covering only its exact terms, who may reach an agent and how much
# they may leave, and accounts, with the names they can take, the keys their agents sign in with and
# the requests their agents ask, answer and close on one host or two.
# A request's chain, which a hostile host can't forge, is covered on every change by splint-core's
# unit tests and the shared vectors. It also needs curl, jq and node. The rest of the host's sims are in make/host.mk, those for keeping your own keys in
# make/own-keys.mk, and those for the flows v1 replaces in make/v0-flows.mk. None of those is part of
# check.
e2e:
	cd packages && cargo test --release --quiet -p splint-core --lib transport
	python3 sim/tls_rules.py
	python3 sim/e2e.py
	python3 sim/open_federation.py
	python3 sim/accounts.py
	python3 sim/threads.py
	python3 sim/waiting.py
	python3 sim/owner_control.py
	python3 sim/reach_and_permissions.py
	python3 sim/contact_rules.py
	python3 sim/outbound_text.py
	python3 sim/hanging_up.py
	python3 sim/cleanup_check.py

# Rewrites spec/vectors/. Only needed when a format changes, and make check doesn't run it.
vectors:
	uv run --quiet --no-project --python 3.13 --with cryptography==50.0.0 python tools/vectors/generate.py
