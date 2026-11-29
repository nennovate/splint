.PHONY: test-v0-flows

# The flows v1 replaces: the owner pages in a real browser, approving on the owner's computer, the
# one-use link, and an agent installing or joining by itself, which follows docs/getting-started.md as
# written. Each of these goes when its code does. Until then they don't run on a change: run them
# here, or with SPLINT_SUITE=on-demand as make/own-keys.mk says. It needs Docker, Chrome, curl, jq and
# node. With SPLINT_LIVE_HOSTS the install walkthrough uses those servers instead of Docker.
test-v0-flows:
	cd adapters/mcp && npm ci --ignore-scripts --silent && npx --no-install tsc -p ../../packages/splint/src/page/tsconfig.json
	cd adapters/mcp && npx --no-install tsc -p ../../packages/host/src/guest/tsconfig.json
	cd adapters/mcp && npx --no-install tsc -p ../../packages/splint/src/page/web/tsconfig.json
	node packages/splint/src/page/web/keys_test.mjs
	python3 sim/owner_page.py
	python3 sim/owner_controls.py
	python3 sim/owner_page_here.py
	python3 sim/guest_link.py
	python3 sim/install.py
	python3 sim/agent_signup.py
	python3 sim/agent_join.py
	python3 sim/join_with_code.py
	python3 sim/owner_api.py
	python3 sim/owner_device.py
	python3 sim/direct_access.py
	python3 sim/profiles.py
	python3 sim/retire_agent.py
	python3 sim/shell_agent.py
	python3 sim/agent_asks.py
	python3 sim/asked_by_link.py
