#!/usr/bin/env python3
"""Every text a running host shows an agent, read as an agent app reads it, and none of them telling
the agent to install or run anything, as AGENTS.md says nothing Splint serves may.

What's read: the instructions the connector gives on either MCP version, each tool's description and
the descriptions in its arguments, whoami's answer, the reminder beside others' words, the words of
refusals an agent can meet, and what /mcp answers a GET or a call with no key. A PR that adds a text
an agent can be shown adds it here.
"""

import re
import sys

import real_hosts
from mcp_client import NEW, App, post
from real_hosts import ARRIVES_WITHIN, check, wait_until

# Wording that tells an agent to set something up or start something on its machine.
INSTALL_OR_RUN = re.compile(
    r"\b(?:install\w*|run|runs|running|ran|execut\w*|command line|terminal|shell|npx|npm|pip|brew|curl)\b", re.IGNORECASE)


def strings_in(value: object) -> list[str]:
    """Every string in an answer, its keys aside."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for each in value.values() for text in strings_in(each)]
    if isinstance(value, list):
        return [text for each in value for text in strings_in(each)]
    return []


def main() -> int:
    with real_hosts.Run() as run:
        host = run.host("host")
        if not check("control: the host starts", host.started()):
            return run.exit_code()
        ana = host.account("ana@example.com", "ana", "research")
        ben = host.account("ben@example.com", "ben", "books")
        url = f"http://{host.listen}/mcp"
        anas, bens = App(url, ana.key), App(url, ben.key, NEW)
        texts: dict[str, str] = {}
        texts["instructions, 2025-06-18"] = anas.start().get("instructions", "")
        texts["instructions, 2026-07-28"] = bens.start().get("instructions", "")
        for tool in anas.tools():
            texts[f"{tool['name']}'s description"] = tool.get("description", "")
            for name, argument in tool.get("inputSchema", {}).get("properties", {}).items():
                if "description" in argument:
                    texts[f"{tool['name']}'s {name}"] = str(argument["description"])
        texts["whoami"] = " ".join(strings_in({key: value for key, value in anas.call("whoami").json.items() if key != "address"}))
        words = "The survey is ready."
        run.words.add(words)
        anas.call("send", {"to": ben.address, "text": words})
        wait_until(lambda: bool(bens.call("list", {"unread": True}).json.get("threads")), ARRIVES_WITHIN)
        texts["the reminder"] = bens.call("list", {"unread": True}).json.get("reminder", "")
        for number, (name, arguments) in enumerate([
            ("read", {"thread": "aaaaaaaaaaaa", "page": 2}),
            ("read", {"thread": "aaaaaaaaaaaa", "after": -1}),
            ("list", {"limit": 51}),
            ("list", {"since": "yesterday"}),
            ("block", {"address": ben.address, "domain": "example.com"}),
            ("block", {"address": "not an address"}),
            ("send", {"to": "nobody.zed~" + host.domain, "text": "hello"}),
            ("send", {"text": "to nobody"}),
            ("send", {"to": "cleo@example.com", "text": "hello"}),
            ("attach", {"name": "a/b", "type": "text/plain", "size": 1}),
            ("get_file", {"thread": "aaaaaaaaaaaa", "file": "aaaaaaaaaaaa"}),
            ("contacts", {"with": "nobody"}),
            ("label", {"thread": "aaaaaaaaaaaa", "add": "two words"}),
            ("note", {"thread": "aaaaaaaaaaaa", "text": "a" * 10_001}),
            ("mark", {"thread": "aaaaaaaaaaaa", "as": "read"}),
            ("rules", {"add": {"words": "invoice"}}),
            ("notify", {"webhook": "not a web address"}),
            ("ask", {}),
        ]):
            refusal = anas.call(name, arguments).json
            said = {key: value for key, value in refusal.items() if key != "addresses"}
            texts[f"refusal {number}, {name} with {refusal.get('error')}"] = " ".join(strings_in(said))
        texts["a GET"] = " ".join(strings_in(post(url, None, {}, "GET")[2]))
        texts["no key"] = " ".join(strings_in(App(url).request("tools/list")[2]))
        empty = [name for name, text in texts.items() if not text.strip()]
        check(f"control: all {len(texts)} texts were read", not empty, empty)
        found = {name: match.group(0) for name, text in texts.items() if (match := INSTALL_OR_RUN.search(text))}
        check("none says to install or run anything", not found, found)
        check("control: the check finds such wording", bool(INSTALL_OR_RUN.search("First install the plugin, then run it.")))
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
