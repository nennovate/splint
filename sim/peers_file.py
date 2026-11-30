#!/usr/bin/env python3
"""A host's peers file, changed while the host runs, with real hosts on Postgres and their accounts'
agents.

    python3 sim/peers_file.py

Who a host exchanges with used to be a setting read at start, so naming a peer, removing one or taking a
peer's new key meant a restart, which cuts off every agent on that host. Now it's a file the running host
reads again every 2 seconds. Each scenario changes a file and shows what the same process then does, and
checks that process never restarted. Hosts ship open to every host, and these keep theirs private, to
the hosts each names, as the changes here are about that list. Each refusal has a control:

- A host named in the file while it runs is reached, both ways, and what waited for it arrives.
- A peer taken out of the file, or blocked, gets nothing more and has nothing taken from it, and what
  was queued for it is held, not lost, and goes once it's named again.
- A file that can't be used, or no file at all, changes nothing, and the log says which file without a
  line for every reading, beside the same file without its bad line, which is taken.
- A `repin` line takes a peer's new key once: left in the file it doesn't let go of the pin again, nor
  does a restart, until it's taken out and put back.
- A host won't start with a file it can't use, or none, starts with only the old SPLINT_PEERS setting,
  and goes by the file when it has both.

What this can't show: an editor that writes a file in place while the host is reading it. The host
takes a list only once two readings agree, and its unit test covers that rule.
"""

import sys
import time
from pathlib import Path

import real_hosts
from other_hosts import DELIVER_PATH, MadeUpHost
from real_hosts import Agent, Host, arrived, check, message, posted, quoted, wait_until, word

# A host reads its file every 2 seconds and takes a change on the second reading that says the same,
# and its delivery worker looks every quarter of a second. So after this long a change is in force,
# or it never will be.
IN_FORCE_SECS = 6


class World:
    def __init__(self, run: real_hosts.Run) -> None:
        self.run = run
        # A host anyone could run, which changes its key, and one of its agents.
        self.peer = MadeUpHost(run, "keyed")
        self.forger = self.peer.agent("starter")
        self.hosts: dict[str, Host] = {}
        self.listed: dict[str, list[str]] = {}
        self.agents: dict[str, Agent] = {}

    def name_peers(self, host: str, peers: list[str], *more: str) -> None:
        """The host's file, naming these peers and keeping it private to them, with any more lines."""
        self.hosts[host].write_peers("".join(f"{line}\n" for line in ["# written by sim/peers_file.py", "private", *(f"peer {peer}" for peer in peers), *more]))

    def all_but(self, host: str, *left_out: str) -> list[str]:
        return [peer for peer in self.listed[host] if peer not in left_out]

    def pid(self, host: str) -> int:
        return self.hosts[host].process.pid

    def never_restarted(self, host: str, pid: int) -> bool:
        process = self.hosts[host].process
        return process is not None and process.pid == pid and process.poll() is None

    @staticmethod
    def due_now(host: Host) -> None:
        """Skips a backoff on this host, so a scenario doesn't sit through it."""
        host.sql("UPDATE outbound SET next_attempt_at = now() WHERE status = 'pending'")


def arrives(world: World, sender: Agent, recipient: Agent, words: str) -> bool:
    """Whether a new message gets from one agent to the other, however long the sender's host backs off."""
    status, _ = sender.tool("send", {"to": recipient.address, "text": words})

    def there() -> bool:
        world.due_now(sender.host)
        return arrived(recipient, words, 0) != ""

    return status == 200 and wait_until(there)


def send_gets(sender: Agent, recipient: Agent, words: str, wanted: int) -> bool:
    """Whether a message comes to get this answer, once a change to a file is in force. It sends once a
    second, as each one that's taken is a real message."""
    for attempt in range(IN_FORCE_SECS + 1):
        if sender.tool("send", {"to": recipient.address, "text": f"{words}, try {attempt}"})[0] == wanted:
            return True
        time.sleep(1)
    return False


def queued(host: Host, words: str) -> str:
    """The queued row's status for the copy of its agent's message with these words."""
    return host.sql(f"SELECT o.status FROM outbound AS o WHERE o.message_id IN (SELECT c.copy_id FROM copies AS c JOIN messages AS m ON m.seq = c.message WHERE m.from_me AND m.text = {quoted(words)})")


def a_host_named_while_running_is_reached(world: World) -> None:
    """Bug: a host named in the file after start is still refused, so a new peer needs a restart."""
    print("\na host named while running", flush=True)
    c = world.hosts["c"]
    ana, cara = world.agents["ana"], world.agents["cara"]
    pid = world.pid("a")
    status, refused = ana.tool("send", {"to": cara.address, "text": "For a host Ana's hasn't named."})
    check("control: Ana's host takes no message for a host it hasn't named", status == 403 and refused.get("error") == "cant_reach", (status, refused))
    waiting = "Sent to Ana before her host named Cara's"
    status, answer = cara.tool("send", {"to": ana.address, "text": waiting})
    thread = answer.get("thread", "")
    words = waiting
    check("control: Cara's host, which names Ana's, takes a message for Ana", status == 200, (status, answer))
    check("control: and Ana's host refuses it, so it waits", wait_until(lambda: c.sql(f"SELECT count(*) FROM outbound WHERE message_id IN (SELECT c.copy_id FROM copies AS c JOIN messages AS m ON m.seq = c.message WHERE m.from_me AND m.text = {quoted(words)}) AND last_failure IS NOT NULL") == "1"),
          c.sql(f"SELECT status, last_failure FROM outbound WHERE message_id IN (SELECT c.copy_id FROM copies AS c JOIN messages AS m ON m.seq = c.message WHERE m.from_me AND m.text = {quoted(words)})"))
    check("control: Ana hasn't got it", arrived(ana, waiting, 0) == "")
    world.name_peers("a", [*world.listed["a"], c.domain])

    def got_it() -> bool:
        world.due_now(c)
        return arrived(ana, waiting, 0) != ""

    check("once the file names Cara's host, the waiting message arrives", wait_until(got_it), word(cara, thread))
    check("and Ana's first message to Cara goes through", arrives(world, ana, cara, "Ana's first to Cara, with nothing restarted"))
    check("with Ana's host never restarted", world.never_restarted("a", pid))
    world.listed["a"].append(c.domain)


def removing_a_peer_holds_mail_both_ways(world: World) -> None:
    """Bug: a peer taken out of the file, or blocked, still gets mail or still has its mail taken."""
    print("\na peer removed, and blocked", flush=True)
    a, b = world.hosts["a"], world.hosts["b"]
    ana, ben = world.agents["ana"], world.agents["ben"]
    check("control: Ana and Ben exchange", arrives(world, ana, ben, "so that Ana has met Ben") and arrives(world, ben, ana, "and Ben has met Ana"))
    pid = world.pid("a")
    # Ben's host is down, so this can't arrive before his host comes out of the file.
    b.stop()
    queued_words = "Queued for a peer about to be removed"
    status, answer = ana.tool("send", {"to": ben.address, "text": queued_words})
    held_thread = answer.get("thread", "")
    check("control: a message is queued for a named peer", status == 200, (status, answer))
    world.name_peers("a", world.all_but("a", b.domain))
    check("what was queued for the removed peer is held", wait_until(lambda: queued(a, queued_words) == "peer_removed", IN_FORCE_SECS), queued(a, queued_words))
    check("control: Ben's host is back", b.started())
    # Due, and its peer up, so a worker that went by the old list would send it on its next pass.
    world.due_now(a)
    time.sleep(1)
    check("the queued message isn't sent", arrived(ben, queued_words, 0) == "", queued(a, queued_words))
    check("and stays held", queued(a, queued_words) == "peer_removed", queued(a, queued_words))
    status, refused = ana.tool("send", {"to": ben.address, "text": "A new message for a removed peer"})
    check("a new message for the removed peer is refused, cant_reach", status == 403 and refused.get("error") == "cant_reach", (status, refused))

    from_ben = "Sent while Ana's host doesn't name Ben's"
    status, answer = ben.tool("send", {"to": ana.address, "text": from_ben})
    thread = answer.get("thread", "")
    words = from_ben
    check("control: Ben's host, which still names Ana's, takes a message for her", status == 200, (status, answer))
    check("mail from the removed peer is refused too", wait_until(lambda: b.sql(f"SELECT count(*) FROM outbound WHERE message_id IN (SELECT c.copy_id FROM copies AS c JOIN messages AS m ON m.seq = c.message WHERE m.from_me AND m.text = {quoted(words)}) AND last_failure IS NOT NULL") == "1"),
          b.sql(f"SELECT status, last_failure FROM outbound WHERE message_id IN (SELECT c.copy_id FROM copies AS c JOIN messages AS m ON m.seq = c.message WHERE m.from_me AND m.text = {quoted(words)})"))
    check("and never reaches Ana", arrived(ana, from_ben, 0) == "")

    world.name_peers("a", world.listed["a"])
    check("once the peer is back in the file, the held message is delivered", wait_until(lambda: word(ana, held_thread)[0] == "delivered", 30), word(ana, held_thread))
    check("and Ben gets it", arrived(ben, queued_words) != "")

    def from_ben_arrived() -> bool:
        world.due_now(b)
        return arrived(ana, from_ben, 0) != ""

    check("and Ben's reaches Ana, without being sent again as a new message", wait_until(from_ben_arrived) and word(ben, thread)[0] == "delivered", word(ben, thread))

    world.name_peers("a", world.listed["a"], f"block {b.domain}")
    check("a block line stops a peer the file still names", send_gets(ana, ben, "For a peer that's named and blocked", 403))
    world.name_peers("a", world.listed["a"])
    check("and taking the line out lets it through again", send_gets(ana, ben, "For a peer no longer blocked", 200))
    check("with Ana's host never restarted", world.never_restarted("a", pid))


def a_file_that_cant_be_used_changes_nothing(world: World) -> None:
    """Bug: a typo in the file, or a moment with no file, cuts a host off from its peers."""
    print("\na file that can't be used", flush=True)
    a, b = world.hosts["a"], world.hosts["b"]
    ana, ben = world.agents["ana"], world.agents["ben"]
    without_ben = "".join(f"peer {peer}\n" for peer in world.all_but("a", b.domain))
    pid = world.pid("a")
    said_before = a.logged().count(str(a.peers_file).encode())
    unusable = {
        "a line that's no directive": f"private\n{without_ben}allow everyone\n",
        "a host that isn't a domain": f"private\n{without_ben}peer not_a_host\n",
        "a peer plain HTTP can't reach": f"private\n{without_ben}peer host.example\n",
        "bytes that aren't text": b"private\n\xff\xfe\n",
    }
    for name, content in unusable.items():
        new = a.peers_file.with_suffix(".new")
        if isinstance(content, bytes):
            new.write_bytes(content)
        else:
            new.write_text(content)
        new.replace(a.peers_file)
        time.sleep(IN_FORCE_SECS)
        check(f"{name}: mail still goes to the peer that file left out", arrives(world, ana, ben, f"Sent under {name}"))
    a.peers_file.unlink()
    time.sleep(IN_FORCE_SECS)
    check("no file at all: mail still goes", arrives(world, ana, ben, "Sent with no peers file there"))
    check("and Ana's host is still running", world.never_restarted("a", pid))
    said = a.logged().count(str(a.peers_file).encode()) - said_before
    # Five unusable files over half a minute are fifteen readings or more, and a line a minute.
    check("its log says which file it couldn't use, without a line for every reading", 1 <= said <= 2, said)
    a.write_peers(f"private\n{without_ben}")
    check("control: the same file without the bad line is taken", send_gets(ana, ben, "For a peer a usable file left out", 403))
    world.name_peers("a", world.listed["a"])
    check("control: and the full list is taken back", send_gets(ana, ben, "Sent once the file was whole", 200))


def a_repin_line_takes_a_new_key_once(world: World) -> None:
    """Bug: a peer that changed its key stays cut off until a restart. Or the line, left in the file,
    lets go of the pin again later, when whoever serves that name then could bring a key of their own."""
    print("\na repin line", flush=True)
    b, run = world.hosts["b"], world.run
    ben = world.agents["ben"]
    peer = world.peer
    sender = peer.agent("desk")
    keys = [peer.key, *(run.work / f"peer-key-{number}.key" for number in (1, 2))]
    public = [peer.published, *(real_hosts.new_key(key) for key in keys[1:])]
    count = iter(range(1000))

    def delivers(signer: Path) -> int:
        words = f"From a peer that changes its key, number {next(count)}."
        run.words.add(words)
        envelope = sender.envelope(ben.id(), message(sender.address, [ben.address], words))
        return real_hosts.deliver(b.domain, envelope, sender.identity, peer.domain, signer)[0]

    def refused(signer: Path) -> bool:
        return 400 <= delivers(signer) < 500

    check("control: the first delivery pins the key the peer published", delivers(keys[0]) == 200)
    peer.publish(public[1])
    check("control: a new key the peer now publishes is refused", refused(keys[1]))
    pid = world.pid("b")
    repin = f"repin {peer.domain}"
    world.name_peers("b", world.listed["b"], repin)
    check("a repin line lets the peer's new key in", wait_until(lambda: delivers(keys[1]) == 200, IN_FORCE_SECS))
    check("and the old key stops working", refused(keys[0]))
    check("with host b never restarted", world.never_restarted("b", pid))

    peer.publish(public[2])
    unused = f"127.0.0.1:{real_hosts.free_port()}"
    world.name_peers("b", [*world.listed["b"], unused], repin)
    # A delivery naming the new peer stops being refused as off the list once this file is in force.
    proofless = {"envelope": "x", "sender_identity": "", "from_host": unused, "proof": "x"}
    check("control: another line of the file changes", wait_until(lambda: posted(f"http://{b.domain}{DELIVER_PATH}", proofless)[0] != 403, IN_FORCE_SECS))
    check("the repin line, still there, doesn't let go of the pin again", refused(keys[2]))
    b.stop()
    check("control: host b restarts with the line still in its file", b.started())
    check("nor does a restart", refused(keys[2]))
    check("control: the key pinned by the line still works", delivers(keys[1]) == 200)
    world.name_peers("b", world.listed["b"])
    time.sleep(IN_FORCE_SECS)
    check("control: with the line out, the pin holds", refused(keys[2]))
    world.name_peers("b", world.listed["b"], repin)
    check("taking the line out and putting it back asks again", wait_until(lambda: delivers(keys[2]) == 200, IN_FORCE_SECS))
    world.name_peers("b", world.listed["b"])


def how_a_host_starts(world: World) -> None:
    """Bug: a host starts with a file it can't use and talks to nobody, or to hosts the operator never
    named. Or a host upgraded with the old setting still set loses its peers."""
    print("\nhow a host starts", flush=True)
    a, run = world.hosts["a"], world.run
    starting = run.host("starting")
    file = starting.peers_file

    def came_up(**settings: str | None) -> bool:
        starting.settings.update(settings)
        starting.start()
        wait_until(lambda: starting.process.poll() is not None or starting.is_up())
        return starting.process.poll() is None

    def hears_host_a() -> int:
        """What this host says to a real delivery from host a, for an agent it doesn't have: 404 when it
        names host a, and 403 when it doesn't."""
        words = "A delivery to a host that's starting."
        run.words.add(words)
        envelope = world.forger.envelope("splint1" + "0" * 64, message(f"x.y~{a.domain}", [f"x.y~{starting.domain}"], words))
        return real_hosts.deliver(starting.domain, envelope, world.forger.identity, a.domain, a.key_file)[0]

    file.write_text(f"private\npeer {a.domain}\n")
    check("control: a host starts with a file it can use", came_up())
    check("control: and hears the peer it names", hears_host_a() == 404, hears_host_a())
    starting.stop()
    for name, content in {
        "a line that's no directive": f"peer {a.domain}\nallow everyone\n",
        "a host that isn't a domain": "peer not_a_host\n",
        "a peer plain HTTP can't reach": "peer host.example\n",
    }.items():
        file.write_text(content)
        check(f"a host won't start with {name} in its file", not came_up())
        starting.stop()
    check("or with a file that isn't there", not came_up(SPLINT_PEERS_FILE=str(run.work / "no-such.peers")))
    starting.stop()
    check("a host with only the old setting starts", came_up(SPLINT_PEERS_FILE=None, SPLINT_PEERS=a.domain))
    check("and hears the peers it lists", hears_host_a() == 404, hears_host_a())
    starting.stop()
    file.write_text("private\n")
    check("control: a host with both the old setting and a file starts", came_up(SPLINT_PEERS_FILE=str(file)))
    check("and goes by the file, which names nobody", hears_host_a() == 403, hears_host_a())
    starting.stop()


def main() -> int:
    with real_hosts.Run() as run:
        world = World(run)
        for name in ("a", "b", "c"):
            world.hosts[name] = run.host(f"host_{name}")
        a, b, c = (world.hosts[name] for name in ("a", "b", "c"))
        world.listed = {"a": [b.domain, world.peer.domain], "b": [a.domain, world.peer.domain], "c": [a.domain]}
        for name, host in world.hosts.items():
            host.peers_file.write_text("".join(f"{line}\n" for line in ["private", *(f"peer {peer}" for peer in world.listed[name])]))
        try:
            if not check("control: three hosts start, each private to the hosts it names", all(host.started() for host in world.hosts.values())):
                return run.exit_code()
            world.agents = {"ana": a.account("ana@example.com", "ana", "desk"), "ben": b.account("ben@example.com", "ben", "books"),
                            "cara": c.account("cara@example.com", "cara", "notes")}
            for scenario in (
                a_host_named_while_running_is_reached,
                removing_a_peer_holds_mail_both_ways,
                a_file_that_cant_be_used_changes_nothing,
                a_repin_line_takes_a_new_key_once,
                how_a_host_starts,
            ):
                scenario(world)
        finally:
            world.peer.stop()
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
