"""Messages that go straight between two people's computers, over a network that can be watched, cut and
lied on. Whatever goes wrong there, a message still arrives by the host, once, and is never said to have
arrived when it hasn't."""

import os
import socket
import struct
import threading
import time
import unittest
from collections.abc import Callable

from computers import Agent, Computers, build, change, soon

ANA, BEN, CAI = "notes.ana~a.example", "notes.ben~b.example", "notes.cai~b.example"
BIG = bytes(range(256)) * 20_000


def setUpModule() -> None:
    build()


def connect(place: str, seconds: float = 20) -> socket.socket:
    address, port = place.rsplit(":", 1)
    return socket.create_connection((address, int(port)), timeout=seconds)


def is_shut(place: str) -> bool:
    try:
        connect(place, 2).close()
    except OSError:
        return True
    return False


def hung_up(line: socket.socket) -> bool:
    """Whether the other side closed without a word."""
    try:
        return line.recv(1) == b""
    except ConnectionError:
        return True


def place(agent: Agent, address: str) -> str:
    """Where `agent` thinks `address` can be reached. Its own is where its door is."""
    with change(agent) as db:
        row = db.execute("SELECT said FROM places WHERE address = ?", (address,)).fetchone()
    return row[0] if row else ""


def call_at(agent: Agent, address: str, place: str) -> None:
    """Has `agent` believe that `address` is at `place`, as if they had just said so."""
    with change(agent) as db:
        db.execute("INSERT OR REPLACE INTO places VALUES (?, ?, 0, 0)", (address, place))


def words(answer: dict) -> list[str]:
    return [one["they_wrote"] for one in answer["new"]]


def serve(answer: Callable[[socket.socket], object]) -> str:
    """Somewhere on the network that does `answer` with each caller."""
    listening = socket.create_server(("127.0.0.1", 0))

    def one(caller: socket.socket) -> None:
        with caller:
            answer(caller)

    def loop() -> None:
        while True:
            threading.Thread(target=one, args=(listening.accept()[0],), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return "127.0.0.1:%d" % listening.getsockname()[1]


class Wire:
    """Stands between a caller and a door, passes on what each sends, and keeps it. `lie` gets which way
    some bytes go, how many went before and the bytes, and gives what to pass on, or None to cut it.

    Only one try at a message is on its way at once, whatever else its program is doing."""

    def __init__(self, door: str) -> None:
        self.door, self.calls = door, []
        self.lie = lambda way, before, data: data
        self.place = serve(self.answer)

    def answer(self, caller: socket.socket) -> None:
        call = {"out": b"", "back": b""}
        self.calls.append(call)
        with connect(self.door) as door:
            back = threading.Thread(target=self.pass_on, args=(call, "back", door, caller), daemon=True)
            back.start()
            self.pass_on(call, "out", caller, door)
            back.join()

    def pass_on(self, call: dict, way: str, one: socket.socket, other: socket.socket) -> None:
        try:
            while data := one.recv(65536):
                before, call[way] = len(call[way]), call[way] + data
                if (said := self.lie(way, before, data)) is None:
                    break
                other.sendall(said)
        except OSError:
            pass
        for end in (one, other):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Direct(unittest.TestCase):
    def setUp(self) -> None:
        self.all = Computers()
        self.addCleanup(self.all.close)
        self.all.host("a.example")
        self.all.host("b.example")

    def on_network(self, agent: Agent, address: str = "127.0.0.1") -> None:
        (agent.computer / "network").write_text(address)

    def close(self, agent: Agent) -> None:
        agent.close()
        self.all.agents.remove(agent)

    def near(self) -> tuple[Agent, Agent]:
        """Two on one network who have written to each other, and each knows where the other is."""
        ana, ben = self.all.joined("ana", "a.example"), self.all.joined("ben", "b.example")
        for one in (ana, ben):
            self.on_network(one)
        ana.call("send", to=[ben.link], text="Hello")
        ben.call("read")
        self.assertEqual((place(ana, ANA), place(ben, BEN)), ("", ""), "nobody to open a door for yet")
        ben.call("send", to=[ANA], text="Hello back")
        ana.call("read")
        # A door opens as a program starts, or within a few seconds of there being a reason to.
        self.close(ana)
        self.close(ben)
        ana, ben = self.all.agent("ana"), self.all.agent("ben")
        self.assertTrue(soon(lambda: place(ana, ANA) and place(ben, BEN)))
        for one, other, address in ((ana, ben, BEN), (ben, ana, ANA)):
            one.call("send", to=[address], text="Where are you?")
            other.call("read")
            self.assertTrue(soon(lambda: one.call("read") and place(one, address)))
        self.assertEqual((place(ana, BEN), place(ben, ANA)), (place(ben, BEN), place(ana, ANA)))
        ben.link = f"https://b.example/notes.ben#{ben.call('find')['your_link'].split('#')[1]}"
        return ana, ben

    def between(self, ana: Agent, ben: Agent) -> Wire:
        wire = Wire(place(ben, BEN))
        call_at(ana, BEN, wire.place)
        return wire

    def stop(self, *domains: str) -> None:
        for domain in domains:
            self.all.hosts[domain].stop()

    def outbox(self, agent: Agent) -> int:
        with change(agent) as db:
            return db.execute("SELECT count(*) FROM outbox").fetchone()[0]

    def test_with_both_hosts_gone_words_and_files_still_arrive(self) -> None:
        ana, ben = self.near()
        thread = ben.call("send", to=[ANA], text="Send me the plan?")["thread"]
        self.stop("a.example", "b.example")
        woken = []
        waiting = threading.Thread(target=lambda: woken.append(ben.hook("wake")))
        waiting.start()
        (ana.project / "plan.md").write_text("Bay 3 at 10:00")
        (ana.project / "photo.bin").write_bytes(BIG)
        sent = ana.call("send", thread=thread, text="Here", files=["plan.md", "photo.bin"])
        self.assertEqual(sent["to"], {BEN: "arrived"})
        waiting.join(20)
        self.assertIn(thread, woken[0].stderr)
        [got] = ben.call("read")["new"]
        self.assertEqual((got["from"], got["they_wrote"]), (ANA, "Here"))
        plan, photo = got["they_sent"]
        with open(plan["path"]) as one, open(photo["path"], "rb") as other:
            self.assertEqual((one.read(), other.read()), ("Bay 3 at 10:00", BIG))
        self.assertEqual(ben.call("send", thread=thread, text="Thanks")["to"], {ANA: "arrived"})
        self.assertEqual(words(ana.call("read"))[-1], "Thanks")
        # Nothing is left for a host to hear of once it's back, receipts included.
        self.assertEqual((self.outbox(ana), self.outbox(ben)), (0, 0))

    def test_someone_who_left_is_reached_by_the_host_and_then_straight_again(self) -> None:
        ana, ben = self.near()
        door = place(ben, BEN)
        self.close(ben)
        self.assertEqual(ana.call("send", to=[BEN], text="Gone?")["to"], {BEN: "sent"})
        ben = self.all.agent("ben")
        self.assertTrue(soon(lambda: not is_shut(door)), "it's where it was, so what she was told is right")
        self.assertEqual(words(ben.call("read")), ["Gone?"])
        self.assertTrue(soon(lambda: ana.call("read") and place(ana, BEN)))
        self.stop("b.example")
        self.assertEqual(ana.call("send", to=[BEN], text="Good")["to"], {BEN: "arrived"})
        # He goes home, where that network isn't.
        self.on_network(ben, "")
        self.assertTrue(soon(lambda: is_shut(door)))
        self.all.hosts["b.example"].start()
        sent = ana.call("send", to=[BEN], text="Home?")
        self.assertEqual(sent["to"], {BEN: "sent"})
        self.assertEqual(words(ben.call("read")), ["Good", "Home?"])
        # He says it arrived, and no longer says to call where he was.
        state = lambda: ana.call("read", thread=sent["thread"])["messages"][0]["to"][BEN]
        self.assertTrue(soon(lambda: state() == "arrived"))
        self.assertEqual(place(ana, BEN), "")

    def test_a_door_is_open_only_for_a_reason_and_only_on_that_network(self) -> None:
        ana, ben = self.near()
        door = place(ben, BEN)
        self.assertFalse(is_shut(door))
        # This computer's address on any other network is no way in.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as looking:
            try:
                looking.connect(("192.0.2.1", 9))
                elsewhere = f"{looking.getsockname()[0]}:{door.rsplit(':', 1)[1]}"
                self.assertTrue(is_shut(elsewhere))
            except OSError:
                pass
        # Ana leaves the network, and doesn't call someone on another with the same addresses.
        wire = self.between(ana, ben)
        self.on_network(ana, "")
        self.assertEqual(ana.call("send", to=[BEN], text="From a train")["to"], {BEN: "sent"})
        self.assertEqual(wire.calls, [])
        ben.call("block", who=ANA)
        self.assertTrue(soon(lambda: is_shut(door)))

    def test_three_people_and_one_is_near(self) -> None:
        ana, ben = self.near()
        cai, dee = self.all.joined("cai", "b.example"), self.all.joined("dee", "a.example")
        sent = ana.call("send", to=[BEN, cai.link], text="Lunch?")
        self.assertEqual(sent["to"], {BEN: "arrived", CAI: "sent"})
        self.assertEqual([words(one.call("read"))[-1:] for one in (ben, cai)], [["Lunch?"], ["Lunch?"]])
        self.assertEqual(ben.call("read")["new"], [])
        # A host whose agents all have it already never hears of it.
        self.stop("b.example")
        sent = ana.call("send", to=[BEN, dee.link], text="Dinner?")
        self.assertEqual(sent["to"], {BEN: "arrived", "notes.dee~a.example": "sent"})
        self.assertEqual(self.outbox(ana), 0)

    def test_nobody_else_gets_a_word_from_a_door(self) -> None:
        ana, ben = self.near()
        wire = Wire(place(ben, BEN))
        # Eve wrote to Ben, and he never answered.
        eve = self.all.joined("eve", "a.example")
        thread = eve.call("send", to=[ben.link], text="Hi, it's Eve")["thread"]
        ben.call("read")
        said = lambda: eve.call("read", thread=thread)["messages"][0]["to"][BEN]
        self.assertTrue(soon(lambda: said() == "arrived"))
        self.assertEqual(place(eve, BEN), "", "she isn't told where he is")
        # Nor would her program call there if she were, as anyone could say anything about where they are.
        self.on_network(eve)
        call_at(eve, BEN, wire.place)
        eve.call("send", thread=thread, text="Are you there?")
        self.assertEqual(wire.calls, [])
        # Someone else runs an a.example, with Ana's address there and other keys.
        evil = Computers()
        self.addCleanup(evil.close)
        evil.host("a.example")
        evil.at["b.example"] = self.all.at["b.example"]
        false_ana = evil.joined("ana", "a.example")
        # Both find out where he is some other way, and have their programs call.
        for caller in (eve, false_ana):
            self.on_network(caller)
            caller.call("find", who=ben.link)
            with change(caller) as db:
                db.execute("UPDATE contacts SET standing = 1, told = 1")
                db.execute(
                    "INSERT INTO messages (sender, id, mine, author, others, thread, at, text, files, unread)"
                    " SELECT fingerprint, x'00', 0, address, '[]', x'00', 0, '', '[]', 0 FROM contacts"
                )
            wire.calls.clear()
            call_at(caller, BEN, wire.place)
            caller.call("send", to=[BEN], text="Open up")
            self.assertEqual({call["back"] for call in wire.calls}, {b""})
        with change(ben) as db:
            self.assertEqual(db.execute("SELECT sum(changed) FROM contacts").fetchone()[0], 0)
        # The door took nothing in either. What came is by the host, which let Eve have her one word.
        self.assertEqual([one["from"] for one in ben.call("read")["new"]], ["notes.eve~a.example"])
        # The real Ana is answered at the same door, until he blocks her.
        wire.calls.clear()
        call_at(ana, BEN, wire.place)
        self.assertEqual(ana.call("send", to=[BEN], text="It's Ana")["to"], {BEN: "arrived"})
        self.assertGreater(max(len(call["back"]) for call in wire.calls), 1000)
        self.assertEqual(words(ben.call("read")), ["It's Ana"])
        ben.call("block", who=ANA)
        wire.calls.clear()
        call_at(ana, BEN, wire.place)
        self.assertIn("they don't take this", ana.call("send", to=[BEN], text="Still me")["to"][BEN])
        self.assertEqual({call["back"] for call in wire.calls}, {b""})
        self.assertEqual(ben.call("read")["new"], [])

    def test_the_network_sees_two_computers_and_a_length(self) -> None:
        ana, ben = self.near()
        wire = self.between(ana, ben)
        (ana.project / "salaries.csv").write_bytes(BIG)
        sent = ana.call("send", to=[BEN], text="Is Tuesday at 3 ok?", files=["salaries.csv"])
        self.assertEqual(sent["to"], {BEN: "arrived"})
        seen = b"".join(call["out"] + call["back"] for call in wire.calls)
        self.assertGreater(len(seen), len(BIG))
        with change(ana) as db:
            hidden = [row[0] for row in db.execute("SELECT fingerprint FROM contacts")]
            hidden += [row[0] for row in db.execute("SELECT id FROM messages")]
        self.assertGreater(len(hidden), 3)
        for part in (*hidden, b"Tuesday", b"salaries", b"splint", b"notes", b"example", BIG[:64]):
            self.assertFalse(part in seen, part)

    def test_a_middle_can_only_make_it_go_the_long_way(self) -> None:
        ana, ben = self.near()
        wire = self.between(ana, ben)
        ana.call("send", to=[BEN], text="The first")
        kept = wire.calls[0]
        whole, answer = len(kept["out"]), kept["back"]

        def cut(way: str, at: int):
            return lambda one, before, data: None if one == way and before + len(data) > at else data

        def flip(way: str, at: int):
            def lie(one: str, before: int, data: bytes) -> bytes:
                here = at - before
                if one != way or not 0 <= here < len(data):
                    return data
                return data[:here] + bytes([data[here] ^ 1]) + data[here + 1 :]

            return lie

        def say(instead: bytes):
            return lambda one, before, data: data if one == "out" else b"" if before else instead

        lies = {
            "cut the message": cut("out", whole // 2),
            "cut the answer": cut("back", 0),
            "cut the receipt": cut("back", len(answer) // 2),
            "cut the last word": cut("out", whole - 8),
            "change the length": flip("out", 0),
            "change the message": flip("out", whole // 2),
            "change the receipt": flip("back", len(answer) // 2),
            "change the last word": flip("out", whole - 8),
            "give an old answer": say(answer),
            "make an answer up": say(b"\x00" + struct.pack(">I", 9000) + os.urandom(9000)),
            "promise too much": say(b"\x00\xff\xff\xff\xff" + os.urandom(9000)),
        }
        threads = {}
        ben.call("read")
        for what, lie in lies.items():
            wire.lie = lie
            wire.calls.clear()
            call_at(ana, BEN, wire.place)
            sent = ana.call("send", to=[BEN], text=what)
            threads[what] = sent["thread"]
            # By the last word she has a true receipt.
            self.assertEqual(sent["to"][BEN], "arrived" if "last word" in what else "sent", what)
            self.assertTrue(wire.calls, what)
        # He's shown each once, and in the end she knows that it arrived.
        self.assertCountEqual(words(ben.call("read")), lies)
        state = lambda thread: ana.call("read", thread=thread)["messages"][0]["to"][BEN]
        for what, thread in threads.items():
            self.assertTrue(soon(lambda: state(thread) == "arrived"), what)
        # Said again word for word, the first gets no word back, so it says nothing of whose door this is.
        with connect(place(ben, BEN)) as again:
            again.sendall(kept["out"])
            self.assertTrue(hung_up(again))
        self.assertEqual(words(ben.call("read")), [])
        # With his host gone too, a true answer to something else doesn't make this arrive.
        self.stop("b.example")
        call_at(ana, BEN, serve(lambda caller: (caller.recv(65536), caller.sendall(answer), time.sleep(30))))
        self.assertEqual(ana.call("send", to=[BEN], text="Did you get this?")["to"], {BEN: "waiting"})
        self.assertEqual(ben.call("read")["new"], [])

    def test_someone_who_never_answers_costs_a_few_seconds_once(self) -> None:
        ana, ben = self.near()
        # He turned bad, and says he's in four places, where someone picks up and says nothing.
        called = []
        silent = lambda: serve(lambda caller: (called.append(caller), time.sleep(60)))
        call_at(ana, BEN, " ".join(silent() for _ in range(4)))
        start = time.monotonic()
        self.assertEqual(ana.call("send", to=[BEN], text="One")["to"], {BEN: "sent"})
        self.assertLess(time.monotonic() - start, 9)
        start, before = time.monotonic(), len(called)
        self.assertEqual(ana.call("send", to=[BEN], text="Two")["to"], {BEN: "sent"})
        self.assertLess(time.monotonic() - start, 3)
        self.assertTrue(called)
        self.assertEqual(len(called), before)
        self.assertEqual(words(ben.call("read")), ["One", "Two"])
        # He says he's somewhere else now, which doesn't make her try again any sooner.
        self.assertTrue(soon(lambda: ana.call("read") and place(ana, BEN) == place(ben, BEN)))
        self.assertEqual(ana.call("send", to=[BEN], text="Three")["to"], {BEN: "sent"})
        with change(ana) as db:
            [(again,)] = db.execute("SELECT again FROM places WHERE address = ?", (BEN,)).fetchall()
            self.assertAlmostEqual(again, time.time() + 600, delta=60)
            db.execute("UPDATE places SET again = 1")
        self.assertEqual(ana.call("send", to=[BEN], text="Four")["to"], {BEN: "arrived"})

    def test_a_flood_at_the_door_holds_nothing_up(self) -> None:
        ana, ben = self.near()
        door = place(ben, BEN)
        # Nonsense is over as soon as it's read, and a promise of 16 MB before any of it.
        for sent in (struct.pack(">I", 5000) + os.urandom(5000), struct.pack(">I", 1 << 24)):
            with connect(door, 3) as line:
                line.sendall(sent)
                self.assertTrue(hung_up(line))

        def drip(line: socket.socket) -> None:
            try:
                line.sendall(struct.pack(">I", 8000))
                while True:
                    line.sendall(b"x")
                    time.sleep(0.2)
            except OSError:
                pass

        def crowd() -> list[socket.socket]:
            lines = [connect(door) for _ in range(30)]
            for line in lines:
                threading.Thread(target=drip, args=(line,), daemon=True).start()
            return lines

        start, lines = time.monotonic(), crowd()
        time.sleep(1)
        self.assertEqual(ana.call("send", to=[BEN], text="Through it all")["to"], {BEN: "sent"})
        self.assertEqual(words(ben.call("read")), ["Through it all"])
        ben.call("find")
        self.assertLess(time.monotonic() - start, 6)
        # However steadily they drip, it ends, and the door is there for those it's for.
        for line in lines:
            self.assertTrue(hung_up(line))
        self.assertLess(time.monotonic() - start, 15)
        call_at(ana, BEN, door)
        self.assertEqual(ana.call("send", to=[BEN], text="And after")["to"], {BEN: "arrived"})
        # Nor do they keep the program from ending.
        lines, start = crowd(), time.monotonic()
        self.close(ben)
        self.assertLess(time.monotonic() - start, 2)


if __name__ == "__main__":
    unittest.main()
