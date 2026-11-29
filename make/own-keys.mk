.PHONY: test-own-keys

# Keeping your own keys: owner keys, what Signet holds, sealing, recovery, delegation and owner-signed
# rules, and what still holds when an agent or a host turns on its owner. That comes back after v1, so
# these don't run on a change. Run them here, or three at once as CI does with
# `SPLINT_SUITE=on-demand python3 tools/ci/shards.py run 1 --of 1`, before a release that touches them.
# It needs Docker, curl, jq and node.
test-own-keys:
	python3 sim/owner_keys.py
	python3 sim/identity_recovery.py
	python3 sim/change_notices.py
	python3 sim/hostile_home_host.py
	python3 sim/key_safety.py
	python3 sim/colluders.py
	python3 sim/payments.py
	python3 sim/grants.py
	python3 sim/fooled_agent.py
	python3 sim/sealed.py
	python3 sim/unopened_mail.py
	python3 sim/delegation.py
	python3 sim/owner_mail_sealed.py
	python3 sim/rules_at_host.py
	python3 sim/switch_host.py
	python3 sim/lost_key_files.py
	python3 sim/host_gone.py
