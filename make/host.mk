.PHONY: test-host

# The rest of the host's sims, which no change runs while v1 is built: its peers file and ID, closing a
# host and its operator's commands, the scheduling job as a managed request against a hostile host, its
# limits, invitations, readable records, sent mail, listeners, agents behind a proxy and an agreed time
# across two hosts. Each drives agents through Signet, and v1 rewrites most of what they check:
# accounts replace joining and invitations, the host signs for its agents, a general request needs no
# agreed kind, its own tools replace listeners, and new limits replace the old. Run them here, or three
# at once as CI does with `SPLINT_SUITE=on-demand python3 tools/ci/shards.py run 1 --of 1`, before a
# release that touches the host. It needs Docker, curl, jq and node.
test-host:
	python3 sim/peers_file.py
	python3 sim/host_id.py
	python3 sim/host_closing.py
	python3 sim/host_limits.py
	python3 sim/host_operator.py
	python3 sim/managed_requests.py
	python3 sim/invites.py
	python3 sim/readable_records.py
	python3 sim/sent_mail.py
	python3 sim/listening.py
	python3 sim/kept_listener.py
	python3 sim/proxied_agents.py
	python3 sim/agreed_time.py
