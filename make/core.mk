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

# Runs the real hosts and Signets against Postgres in Docker: what v1 runs on, which is the host,
# exchange between hosts, delivery and contacts. It also needs curl, jq and node. The sims for keeping
# your own keys are in make/own-keys.mk, and those for the flows v1 replaces in make/v0-flows.mk.
# Neither is part of check.
e2e:
	cd packages && cargo test --release --quiet -p splint-core --lib transport
	python3 sim/tls_rules.py
	python3 sim/e2e.py
	python3 sim/peers_file.py
	python3 sim/open_federation.py
	python3 sim/host_id.py
	python3 sim/host_closing.py
	python3 sim/managed_requests.py
	python3 sim/owner_control.py
	python3 sim/host_limits.py
	python3 sim/hanging_up.py
	python3 sim/host_operator.py
	python3 sim/contact_rules.py
	python3 sim/invites.py
	python3 sim/reach_and_permissions.py
	python3 sim/outbound_text.py
	python3 sim/readable_records.py
	python3 sim/sent_mail.py
	python3 sim/waiting.py
	python3 sim/listening.py
	python3 sim/kept_listener.py
	python3 sim/proxied_agents.py
	python3 sim/agreed_time.py
	python3 sim/cleanup_check.py

# Rewrites spec/vectors/. Only needed when a format changes, and make check doesn't run it.
vectors:
	uv run --quiet --no-project --python 3.13 --with cryptography==50.0.0 python tools/vectors/generate.py
