.PHONY: test-host

# The rest of the host's sims, which no change runs: the host's ID and its peers file followed while it
# runs, what keeps callers from stopping it, its operator's commands and settings check, and a host run
# from its container image with docker compose, which compiles a release build. Run them
# here, or as CI does with `SPLINT_SUITE=on-demand python3 tools/ci/shards.py run 1 --of 1`, before a
# release that touches the host. It needs Docker.
test-host:
	python3 sim/host_id.py
	python3 sim/peers_file.py
	python3 sim/host_limits.py
	python3 sim/host_operator.py
	python3 sim/container_image.py
