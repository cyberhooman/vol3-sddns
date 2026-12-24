"""Tests for linux.sddns. No memory image is needed: each test builds the memory of a small systemd-resolved.

    python -X utf8 tests/test_sddns.py             all tests, a few seconds
    python -X utf8 tests/test_sddns.py --mutants   proves that the tests can fail: puts one mistake at a
                                                                    time in a copy of the plugin and runs all tests on it
The structures are written down here a second time, field by field from systemd's source, and ctypes works out where each
field is. So a wrong number in the plugin's LAYOUTS makes these tests fail.
"""

import concurrent.futures
import ctypes
import datetime
import ipaddress
import os
import pathlib
import random
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from volatility3.framework import exceptions, renderers

PLUGIN = os.environ.get("SDDNS_PLUGIN") or pathlib.Path(__file__).parent.parent / "plugins" / "linux" / "sddns.py"


def load(source):
    module = types.ModuleType("sddns_under_test")
    sys.modules[module.__name__] = module
    exec(compile(source, str(PLUGIN), "exec"), module.__dict__)
    return module


SOURCE = pathlib.Path(PLUGIN).read_text(encoding="utf8")
sddns = load(SOURCE)

VERSIONS = (235, 247, 248, 249, 250, 251, 253, 254, 255, 256, 262)
SEC = 1_000_000
BOOT = 1_790_000_000 * SEC  # when the machine started
NOW = 50_000 * SEC  # how long it ran when the image was made
NEVER = 2**64 - 1
HEAP = 0x55D0C0DE0000
CODE = 0x55D0AAAA1230  # a function of systemd, not in the writable memory
SERVER, SERVER6 = "192.0.2.53", "2001:db8::53"
A, NS, CNAME, SOA_, PTR, MX, TXT, AAAA, SRV, DNAME, SVCB, HTTPS, CAA, ODD, ANY = 1, 2, 5, 6, 12, 15, 16, 28, 33, 39, 64, 65, 257, 731, 255

C = {"P": ctypes.c_uint64, "Q": ctypes.c_uint64, "I": ctypes.c_uint32, "H": ctypes.c_uint16, "B": ctypes.c_uint8, "A": ctypes.c_uint32 * 4, "U": ctypes.c_uint64 * 7}


def cstruct(text):
    """A C structure from "name:type name:type". P is a pointer, A an address, U the union with the data of a record."""
    return type("S", (ctypes.Structure,), {"_fields_": [(f.split(":")[0], C[f.split(":")[1]]) for f in text.split()]})


def shapes(v):
    """The structures of one version of systemd (resolved-dns-cache.c, -rr.h, -answer.h, -packet.h, prioq.c)."""
    owner = "ifindex:I owner_family:I owner_address:A prioq_idx:I next:P prev:P"
    more = "answer:P full_packet:P"
    packet = "n_ref:I protocol:I size:Q allocated:Q rindex:Q max_size:Q"
    parsed = "data:P names:P opt_start:Q opt_size:Q question:P answer:P opt:P"
    sender = "ifindex:I family:I ipproto:I sender:A destination:A sender_port:H destination_port:H ttl:I"
    out = {
        "key": "n_ref:I class_:H type:H name:P",
        "text": "length:Q next:P prev:P",
        "param": "key:H length:Q next:P prev:P",
        "prioq": "compare:P n_items:I n_allocated:I items:P" if v < 254 else "compare:P n_items:I items:P",
        "generic": "a:P b:Q",
        "name": "a:P",
        "soa": "a:P b:P c:I d:I e:I f:I g:I",
        "svcb": "a:H b:P c:P",
    }
    if v < 248:
        out["item"] = f"type:I key:P rr:P rcode:I until:Q flags:B {owner}"
    elif v < 249:
        out["item"] = f"type:I key:P rr:P {more} rcode:I until:Q shared:B query_flags:Q dnssec:I {owner}"
    else:
        valid = "until_valid:Q" if v >= 254 else ""
        out["item"] = f"type:I rcode:I key:P rr:P {more} until:Q {valid} query_flags:Q dnssec:I {owner} shared:B"
    if v < 249:
        out["record"] = "n_ref:I key:P to_string:P ttl:I expiry:Q signer:I source:I flags:B wire:P wire_size:Q wire_at:Q data:U"
        out["mx"], out["srv"] = "b:H a:P", "b:H c:H d:H a:P"
    else:
        out["record"] = "n_ref:I ttl:I expiry:Q key:P to_string:P signer:B source:B flags:B canonical:B wire:P wire_size:Q wire_at:Q data:U"
        out["mx"], out["srv"] = "a:P b:H", "a:P b:H c:H d:H"
    if v < 248:
        out["packet"] = f"{packet} {parsed} {sender} more:P bits:B"
    elif v < 249:
        out["packet"] = f"{packet} fragsize:Q {parsed} {sender} timestamp:Q more:P bits:B"
    else:
        out["packet"] = f"{packet} fragsize:Q {parsed} more:P timestamp:Q {sender} on_stack:B extracted:B refuse:B canonical:B"
    if v < 251:
        out["answer"], out["answer_item"] = "n_ref:I set:P n_rrs:Q n_allocated:Q", "rr:P rrsig:P ifindex:I flags:I"
    else:
        out["answer"], out["answer_item"] = "n_ref:I items:P", "n_ref:I rr:P rrsig:P ifindex:I flags:I"
    return {name: cstruct(text) for name, text in out.items()}


def address(text):
    """An address as it is in an in_addr_union."""
    return (ctypes.c_uint32 * 4).from_buffer_copy(ipaddress.ip_address(text).packed.ljust(16, b"\0"))


# DNS data for the network, and what we want to see for it


def wire_name(*labels):
    return b"".join(bytes([len(x)]) + x for x in (x.encode("latin-1") for x in labels)) + b"\0"


def dns(text):
    return wire_name(*text.split(".")) if text != "." else b"\0"


def wire_record(name, kind, ttl, data, klass=1):
    return (name if isinstance(name, bytes) else dns(name)) + struct.pack(">HHIH", kind, klass, ttl, len(data)) + data


def wire_packet(name, kind, answers=(), others=(), code=0, flags=0x8180, klass=1, questions=1):
    head = struct.pack(">6H", 0x1234, flags | code, questions, len(answers), len(others), 0)
    return head + (name if isinstance(name, bytes) else dns(name)) + struct.pack(">HH", kind, klass) + b"".join([*answers, *others])


SVC = {1: b"\2h2\2h3", 3: b"\x01\xbb", 4: bytes([192, 0, 2, 21, 192, 0, 2, 22]), 6: bytes.fromhex("20010db8" + "0" * 22 + "21"), 7: b"/q{?dns}"}
SVC_TEXT = 'alpn="h2,h3" port=443 ipv4hint=192.0.2.21,192.0.2.22 ipv6hint=2001:db8::21 key7="/q{?dns}"'
SVC_WIRE = b"".join(struct.pack(">HH", k, len(v)) + v for k, v in SVC.items())
RECORDS = {  # type: (the data for Machine.record, the data on the network, the text)
    A: ("192.0.2.10", bytes([192, 0, 2, 10]), "192.0.2.10"),
    AAAA: ("2001:db8::10", bytes.fromhex("20010db8" + "0" * 22 + "10"), "2001:db8::10"),
    CNAME: (("name", "other.example.net"), dns("other.example.net"), "other.example.net"),
    NS: (("name", "ns.example.com"), dns("ns.example.com"), "ns.example.com"),
    PTR: (("name", "host.example.com"), dns("host.example.com"), "host.example.com"),
    DNAME: (("name", ""), b"\0", "."),
    MX: (("mx", "mail.example.com", 10), b"\0\x0a" + dns("mail.example.com"), "10 mail.example.com"),
    SRV: (("srv", "sip.example.com", 1, 2, 5060), b"\0\1\0\2\x13\xc4" + dns("sip.example.com"), "1 2 5060 sip.example.com"),
    SOA_: (("soa", "ns.example.com", "root.example.com", 7, 3600, 600, 86400, 900), dns("ns.example.com") + dns("root.example.com") + struct.pack(">5I", 7, 3600, 600, 86400, 900), "ns.example.com root.example.com 7 3600 600 86400 900"),
    TXT: ([b"v=1 \"a\"", b"tab\t\xc3"], b"\x07v=1 \"a\"\x05tab\t\xc3", '"v=1 \\034a\\034" "tab\\009\\195"'),
    HTTPS: (("svcb", 1, "", SVC), b"\0\1\0" + SVC_WIRE, "1 . " + SVC_TEXT),
    SVCB: (("svcb", 0, "pool.example.com", {}), b"\0\0" + dns("pool.example.com"), "0 pool.example.com"),
    ODD: (b"\xde\xad\0\xff", b"\xde\xad\0\xff", "\\# 4 dead00ff"),
}


class Machine:
    """The writable memory of a systemd-resolved of one version."""

    def __init__(self, version):
        self.version, self.shape, self.data = version, shapes(version), bytearray(1 << 17)
        self.end, self.known = 0x100, {}

    def new(self, content):
        """Like malloc: the size stands in front of the memory."""
        content = bytes(content)
        self.end += -self.end % 16 + 16
        at, size = self.end, max(24, len(content))
        self.data[at - 8 : at] = struct.pack("<Q", (size + 23) // 16 * 16 | 1)
        self.data[at : at + len(content)] = content
        self.end += size
        return HEAP + at

    def write(self, where, content):
        self.data[where - HEAP : where - HEAP + len(content)] = content

    def make(self, shape, **fields):
        return self.shape[shape](**fields)

    def text(self, value):
        return self.new(value.encode() + b"\0")

    def key(self, name, kind, inside=False):
        """A DnsResourceKey. systemd puts the name right after it for some."""
        if inside:
            return self.new(bytes(self.make("key", n_ref=1, class_=1, type=kind)) + name.encode() + b"\0")
        return self.new(self.make("key", n_ref=2, class_=1, type=kind, name=self.text(name)))

    def record(self, name, kind, ttl, value=None, expiry=NEVER):
        """A DnsResourceRecord with its key."""
        value, flags = RECORDS[kind][0] if value is None else value, 0
        if kind in (SVCB, HTTPS) and self.version < 256:
            value = struct.pack(">H", value[1]) + dns(value[2] or ".") + (SVC_WIRE if value[3] else b"")
        if isinstance(value, bytes):  # systemd does not take these apart
            data = self.make("generic", a=self.new(value), b=len(value))
        elif isinstance(value, str):
            data = address(value)
        elif isinstance(value, list):
            data = self.make("name", a=self.chain("text", [(dict(length=len(t)), t) for t in value]))
        elif value[0] == "svcb":
            params = self.chain("param", [(dict(key=k, length=len(v)), v) for k, v in value[3].items()])
            data = self.make("svcb", a=value[1], b=self.text(value[2]), c=params)
        else:
            rest = [self.text(x) if isinstance(x, str) else x for x in value[1:]]
            data = self.make(value[0], **dict(zip("abcdefg", rest)))
        union = C["U"].from_buffer_copy(bytes(data).ljust(56, b"\0"))
        return self.new(self.make("record", n_ref=1, key=self.key(name, kind), ttl=ttl, expiry=expiry, flags=flags, data=union))

    def chain(self, shape, items):
        """A linked list, made from its end."""
        following = 0
        for fields, content in reversed(items):
            following = self.new(bytes(self.make(shape, next=following, **fields)) + content)
        return following

    def reply(self, *records):
        """A DnsAnswer: an array, or an OrderedSet from 251 on."""
        if self.version < 251:
            head = self.make("answer", n_ref=1, n_rrs=len(records), n_allocated=len(records) + 2)
            return self.new(bytes(head) + b"".join(bytes(self.make("answer_item", rr=r)) for r in records) + b"\xee" * 24)
        entries = [struct.pack("<QQII", item, item, 0xFFFFFFFF, 0xFFFFFFFF) for item in (self.new(self.make("answer_item", n_ref=1, rr=r)) for r in records)]
        if len(entries) < 2:  # hash_ops, then 39 bytes with room for one entry, then the bits
            head = struct.pack("<Q", CODE) + b"".join(entries).ljust(39, b"\0") + bytes([1 | len(entries) << 3])
        else:
            table = [bytes(24)] * (2 * len(entries))
            table[1::2] = entries
            head = struct.pack("<QQ16sIII3xB", CODE, self.new(b"".join(table)), b"k" * 16, len(entries), len(table), 1, 1 | 4)
        return self.new(self.make("answer", n_ref=1, items=self.new(head)))

    def item(self, name, kind, record=0, reply=0, until=0, result=0, server=SERVER, key=0):
        """A DnsCacheItem, not in a queue yet."""
        fields = dict(type=result, rcode=(0, 0, 3, 2)[result], key=key or self.key(name, kind), rr=record, until=until, owner_family=10 if ":" in server else 2, owner_address=address(server))
        if self.version >= 248:
            fields["answer"] = reply
        if self.version >= 254:
            fields.update(until=until + 3600 * SEC, until_valid=until)
        return self.new(self.make("item", **fields))

    def queue(self, *items):
        """The queue of one cache, which also tells each item its place."""
        table = self.new(b"".join(struct.pack("<QQ", item, item + self.shape["item"].prioq_idx.offset) for item in items))
        for place, item in enumerate(items):
            self.write(item + self.shape["item"].prioq_idx.offset, struct.pack("<I", place))
        head = self.make("prioq", compare=CODE, n_items=len(items), items=table)
        if self.version < 254:
            head.n_allocated = len(items) + 3
        return self.new(head), table

    def packet(self, wire, server=SERVER, received=0, after=b"\0" * 600):
        """A DnsPacket with the data right after it."""
        head = self.make("packet", n_ref=1, size=len(wire), family=0 if not server else 10 if ":" in server else 2, sender=address(server or "0.0.0.0"), ttl=64)
        if self.version >= 248:
            head.timestamp = received
        return self.new(bytes(head) + wire + after) + ctypes.sizeof(head)

    def read(self, holes=(), version=None):
        """What the plugin finds. The numbers in holes are the pages that are not in the image."""
        parts = []
        for start in range(0, self.end + 1024, 4096):
            if start // 4096 not in holes:
                if start // 4096 - 1 in holes or not parts:
                    parts.append((HEAP + start, b""))
                parts[-1] = (parts[-1][0], parts[-1][1] + bytes(self.data[start : start + 4096]))
        return sddns.Resolved.fitting(sddns.Memory(parts), self.version if version is None else version, BOOT, NOW)


def lookup(m, name, kind, at, ttl=600, value=None, **more):
    """One answered question in the cache, as systemd does it."""
    record = m.record(name, kind, ttl, value)
    return m.item(name, kind, record, m.reply(record), at + min(ttl, 7200) * SEC, **more)


def short(entry):
    return entry.name, entry.kind, entry.result, entry.answer, entry.ttl, entry.received, entry.until, entry.server, entry.source


def each(test):
    """Runs a test once for each version of systemd, with an empty machine."""

    def run(self):
        for version in VERSIONS:
            with self.subTest(systemd=version):
                test(self, Machine(version))

    return run


class Cache(unittest.TestCase):
    @each
    def test_every_type(self, m):
        items, want = [], []
        for n, (kind, (_, _, text)) in enumerate(RECORDS.items()):
            at, ttl = (100 + 7 * n) * SEC + n, 300 + n
            items.append(lookup(m, f"n{n}.example.com", kind, at, ttl, server=SERVER6 if n % 2 else SERVER))
            want.append((f"n{n}.example.com", kind, 0, text, ttl, at, at + ttl * SEC, SERVER6 if n % 2 else SERVER, "cache"))
        m.queue(*items)
        entries, lost = m.read().cache()
        self.assertEqual(sorted(map(short, entries)), sorted(want))
        self.assertEqual({e.address for e in entries}, set(items))
        self.assertEqual(lost, 0)

    @each
    def test_types_that_are_not_taken_apart(self, m):
        m.queue(lookup(m, "example.com", CAA, SEC, value=("soa", "x", "y", 1, 2, 3, 4, 5)))
        self.assertEqual(m.read().cache()[0][0].answer, "(not decoded)")

    @each
    def test_unparsable_record_is_shown_as_it_came(self, m):
        record = m.record("bad.example.com", A, 60, b"\1\2\3")
        m.write(record + m.shape["record"].flags.offset, b"\1")
        m.queue(m.item("bad.example.com", A, record, m.reply(record), 100 * SEC))
        self.assertEqual(m.read().cache()[0][0].answer, "\\# 3 010203")

    @each
    def test_negative_answers(self, m):
        soa = lambda ttl, minimum: m.reply(m.record("example.com", SOA_, ttl, ("soa", "a", "b", 1, 2, 3, 4, minimum)))
        keeps = m.version >= 248  # before that systemd forgets the reply, and with it the time
        m.queue(
            m.item("gone.example.com", ANY, 0, soa(900, 70), 170 * SEC, 2),
            m.item("none.example.com", MX, 0, soa(80, 900), 280 * SEC, 1),
            m.item("fail.example.com", A, 0, 0, 1000 * SEC, 3),
        )
        entries = {e.name: short(e)[1:] for e in m.read().cache()[0]}
        self.assertEqual(
            entries,
            {
                "gone.example.com": (ANY, 2, "", None, 100 * SEC if keeps else None, 170 * SEC, SERVER, "cache"),
                "none.example.com": (MX, 1, "", None, 200 * SEC if keeps else None, 280 * SEC, SERVER, "cache"),
                "fail.example.com": (A, 3, "", None, (990 if keeps else 970) * SEC, 1000 * SEC, SERVER, "cache"),
            },
        )

    @each
    def test_the_whole_reply_decides_when_it_runs_out(self, m):
        if m.version < 248:
            return  # these versions use the lifetime of the record itself
        record = m.record("www.example.com", A, 3600)
        rest = [m.record("example.com", NS, 300), m.record("ns.example.com", A, 45)]
        m.queue(m.item("www.example.com", A, record, m.reply(record, *rest), 145 * SEC))
        (entry,) = m.read().cache()[0]
        self.assertEqual((entry.received, entry.until, entry.ttl), (100 * SEC, 145 * SEC, 3600))

    @each
    def test_two_hours_at_most(self, m):
        m.queue(lookup(m, "week.example.com", A, 100 * SEC, 604800))
        (entry,) = m.read().cache()[0]
        self.assertEqual((entry.received, entry.until), (100 * SEC, 7300 * SEC))

    @each
    def test_signature(self, m):
        for until, ends, received in ((400, 401, None), (400, 100_000, 100 * SEC)):
            m.data[:], m.end = bytes(len(m.data)), 0x100
            record = m.record("signed.example.com", A, 300, expiry=BOOT + ends * SEC)
            m.queue(m.item("signed.example.com", A, record, m.reply(record), until * SEC))
            self.assertEqual(m.read().cache()[0][0].received, received)

    @each
    def test_a_time_that_can_not_be_is_not_shown(self, m):
        m.queue(lookup(m, "past.example.com", A, -100 * SEC), lookup(m, "later.example.com", A, NOW + 5 * SEC, 60))
        self.assertEqual([e.received for e in m.read().cache()[0]], [None, None])

    @each
    def test_records_that_came_along(self, m):
        alias, target = m.record("www.example.com", CNAME, 300), m.record("other.example.net", A, 90)
        m.queue(m.item("www.example.com", CNAME, alias, m.reply(alias, target), 190 * SEC), m.item("other.example.net", A, target, 0, 190 * SEC))
        got = {e.name: (e.source, e.received) for e in m.read().cache()[0]}
        if m.version >= 248:
            self.assertEqual(got, {"www.example.com": ("cache", 100 * SEC), "other.example.net": ("side record", 100 * SEC)})
        else:
            self.assertEqual(got["other.example.net"], ("cache", 100 * SEC))

    @each
    def test_names(self, m):
        long = ".".join(["l" * 63] * 3 + ["x" * 61])
        names = ["xn--bcher-kva.example", "a\\032b.example.com", "dot\\.s.example.com", "\\195\\188.example.com", "UPPER.example.com", long, "_x._tcp.example.com", ""]
        m.queue(*[lookup(m, n, A, SEC) for n in names])
        self.assertEqual([e.name for e in m.read().cache()[0]], names[:-1] + ["."])

    @each
    def test_name_inside_the_key(self, m):
        record = m.record("in.example.com", A, 60)
        m.queue(m.item("", A, record, m.reply(record), 100 * SEC, key=m.key("in.example.com", A, inside=True)))
        self.assertEqual(m.read().cache()[0][0].name, "in.example.com")

    @each
    def test_upper_and_lower_case_are_the_same_name(self, m):
        record = m.record("Mixed.Example.com", A, 60)
        m.queue(m.item("mixed.example.com", A, record, m.reply(record), 100 * SEC))
        self.assertEqual(m.read().cache()[0][0].answer, "192.0.2.10")

    @each
    def test_one_queue_for_each_cache(self, m):
        m.queue(*[lookup(m, f"a{n}.example.com", A, SEC) for n in range(5)])
        m.queue(*[lookup(m, f"b{n}.example.com", A, SEC) for n in range(3)])
        entries, lost = m.read().cache()
        self.assertEqual((len(entries), lost), (8, 0))

    @each
    def test_old_table_of_a_queue(self, m):
        """A queue that grew leaves its old table behind. Its items are still there, they must not count twice."""
        items = [lookup(m, f"a{n}.example.com", A, SEC) for n in range(5)]
        head, old = m.queue(*items[:4])
        m.write(head, bytes(24))
        m.queue(*items)
        m.new(struct.pack("<QQQQ", 0x21, 0x9000000003, old, 0))  # looks a bit like the head of a queue
        m.new(struct.pack("<QQQQ", CODE, 0x332086C0, old, 0))
        entries, lost = m.read().cache()
        self.assertEqual((len(entries), lost), (5, 0))

    @each
    def test_items_that_are_free_again(self, m):
        items = [lookup(m, f"a{n}.example.com", A, SEC) for n in range(4)]
        m.write(m.queue(*items)[0], bytes(24))
        m.queue(*items[:2])
        for n, item in enumerate(items[2:]):  # free() writes its own data over the first 16 bytes
            m.write(item, struct.pack("<QQ", 0x55D1129C0 + n, 0x1122334455667788))
        entries, lost = m.read().cache()
        self.assertEqual(([e.name for e in entries], lost), (["a0.example.com", "a1.example.com"], 0))

    @each
    def test_removed_items_that_stay_as_they_were(self, m):
        """Fedora 45: after a flush the items are still in memory. No queue lists them any more."""
        items = [lookup(m, f"a{n}.example.com", A, SEC) for n in range(4)]
        head, table = m.queue(*items)
        m.write(head, struct.pack("<QI", CODE, 1))  # the queue has one item left, the table still has four
        record = struct.unpack_from("<Q", m.data, items[3] + m.shape["item"].rr.offset - HEAP)[0]
        m.write(record, bytes(4))  # nothing uses the record of the last one
        m.queue(lookup(m, "new.example.com", A, SEC))
        entries, lost = m.read().cache()
        self.assertEqual({e.name: e.source for e in entries}, {"a0.example.com": "cache", "a1.example.com": "maybe old", "a2.example.com": "maybe old", "new.example.com": "cache"})
        self.assertEqual(lost, 0)

    def test_missing_pages(self):
        """Without a page the plugin may say less, but nothing else."""
        for version in (247, 248, 250, 252, 257):
            m = Machine(version)
            m.queue(*[lookup(m, f"n{n}.example.com", kind, (n + 1) * SEC) for n, kind in enumerate(list(RECORDS) * 6)])
            whole, lost = m.read().cache()
            whole = {e.address: e for e in whole}
            self.assertEqual((len(whole), lost), (6 * len(RECORDS), 0))
            missing = unread = 0
            for page in range(m.end // 4096 + 1):
                entries, lost = m.read({page}).cache()
                missing += lost
                self.assertLessEqual(len(entries) + lost, len(whole))
                for e in entries:
                    full = whole[e.address]
                    self.assertEqual((e.name, e.kind, e.result, e.until, e.server), (full.name, full.kind, full.result, full.until, full.server))
                    self.assertIn(e.source, ("maybe old", full.source))
                    self.assertIn(e.answer, (None, full.answer))
                    self.assertIn(e.received, (None, full.received))
                    unread += e.answer is None
            self.assertGreater(missing, 0)
            self.assertGreater(unread, 0)

    @each
    def test_broken_items(self, m):
        good = lambda: lookup(m, "good.example.com", A, SEC)
        item, key, record = m.shape["item"], m.shape["key"], m.shape["record"]
        other = m.record("other.example.com", A, 60)
        broken = {
            "result": lambda i: m.write(i + item.type.offset, b"\4"),
            "code": lambda i: m.write(i + item.rcode.offset, b"\5"),
            "no record": lambda i: m.write(i + item.rr.offset, bytes(8)),
            "family": lambda i: m.write(i + item.owner_family.offset, b"\3"),
            "until": lambda i: m.write(i + (item.until_valid if m.version >= 254 else item.until).offset, struct.pack("<Q", NOW + 7201 * SEC)),
            "key": lambda i: m.write(i + item.key.offset, b"\0" * 8),
            "class": lambda i: m.write(m.key_of(i) + key.class_.offset, b"\3"),
            "name": lambda i: m.write(m.key_of(i) + key.name.offset, struct.pack("<Q", m.new(b"a\nb.example.com\0"))),
        }
        m.key_of = lambda i: struct.unpack_from("<Q", m.data, i + item.key.offset - HEAP)[0]
        for what, change in broken.items():
            with self.subTest(broken=what):
                m.data[:], m.end = bytes(len(m.data)), 0x100
                items = [good(), good()]
                m.queue(*items)
                change(items[1])
                entries, lost = m.read().cache()
                self.assertEqual(([e.address for e in entries], lost), (items[:1], 1))
        with self.subTest(broken="the record belongs to another name"):
            m.data[:], m.end = bytes(len(m.data)), 0x100
            record = m.record("other.example.com", A, 60)
            m.queue(m.item("good.example.com", A, record, m.reply(record), 100 * SEC))
            (entry,) = m.read().cache()[0]
            self.assertEqual((entry.answer, entry.ttl, entry.received), (None, None, None))

    @each
    def test_lists_without_an_end(self, m):
        text = m.new(bytes(m.make("text", length=1)) + b"x")
        m.write(text + 8, struct.pack("<Q", text))
        record = m.record("loop.example.com", TXT, 60, ("name", ""))
        m.write(record + m.shape["record"].data.offset, struct.pack("<Q", text))
        m.queue(m.item("loop.example.com", TXT, record, m.reply(record), 100 * SEC))
        self.assertIsNone(m.read().cache()[0][0].answer)

    @each
    def test_unknown_version(self, m):
        """Without a version the plugin tries all layouts and takes the one that fits."""
        m.queue(*[lookup(m, f"n{n}.example.com", kind, (n + 1) * SEC) for n, kind in enumerate(RECORDS)])
        known, unknown = m.read().cache()[0], m.read(version=0).cache()[0]
        self.assertEqual(list(map(short, known)), list(map(short, unknown)))
        self.assertEqual(len(known), len(RECORDS))

    @each
    def test_nothing_in_memory(self, m):
        self.assertEqual((m.read().cache(), list(m.read().packets())), (([], 0), []))
        m.queue()
        self.assertEqual(m.read().cache(), ([], 0))
        self.assertEqual(sddns.Resolved.fitting(sddns.Memory([]), None, BOOT, NOW).cache(), ([], 0))

    def test_random_damage_never_stops_the_plugin(self):
        for version in (247, 248, 250, 252, 257):
            m, rng = Machine(version), random.Random(version)
            m.queue(*[lookup(m, f"n{n}.example.com", kind, (n + 1) * SEC) for n, kind in enumerate(RECORDS)])
            for kind, (_, wire, _) in RECORDS.items():
                m.packet(wire_packet("p.example.com", kind, [wire_record("p.example.com", kind, 60, wire)]), after=b"\0" * 40)
            clean = bytes(m.data)
            for _ in range(60):
                m.data[:] = clean
                for _ in range(40):
                    m.data[rng.randrange(0x100, m.end)] = rng.choice((0, 1, 0xC0, 0xFF, rng.randrange(256)))
                resolved = m.read()
                resolved.cache()
                list(resolved.packets())


class Packets(unittest.TestCase):
    def one(self, wire, version=252, **more):
        m = Machine(version)
        m.packet(wire, **more)
        return [(e.name, e.kind, e.result, e.answer, e.ttl) for e in m.read().packets()]

    def test_every_type(self):
        for version in VERSIONS:
            for kind, (_, wire, text) in RECORDS.items():
                with self.subTest(systemd=version, kind=kind):
                    m = Machine(version)
                    m.new(b"x" * 10)
                    at = m.packet(wire_packet("www.example.com", kind, [wire_record(b"\xc0\x0c", kind, 60, wire)]), received=77 * SEC)
                    (entry,) = m.read().packets()
                    self.assertEqual(short(entry), ("www.example.com", kind, 0, text, 60, 77 * SEC if version >= 248 else None, None, SERVER, "reply packet"))
                    self.assertEqual(entry.address, at)

    def test_ipv6_server(self):
        for version in VERSIONS:
            m = Machine(version)
            m.packet(wire_packet("a.example.com", A, [wire_record("a.example.com", A, 60, bytes(4))]), server=SERVER6)
            self.assertEqual([(e.server, e.received) for e in m.read().packets()], [(SERVER6, None)])

    def test_reply_to_a_program(self):
        for version in VERSIONS:
            m = Machine(version)
            m.packet(wire_packet("a.example.com", A, [wire_record("a.example.com", A, 60, bytes(4))]), server=None, received=0)
            self.assertEqual([(e.source, e.server, e.received) for e in m.read().packets()], [("reply to a program", None, None)])

    def test_time_that_can_not_be(self):
        m = Machine(252)
        m.packet(wire_packet("a.example.com", A, [wire_record("a.example.com", A, 60, bytes(4))]), received=NOW + 1)
        self.assertIsNone(next(m.read().packets()).received)

    def test_several_records(self):
        chain = [wire_record(b"\xc0\x0c", CNAME, 300, b"\5other\xc0\x10"), wire_record(b"\5other\xc0\x10", A, 60, bytes([192, 0, 2, 1]))]
        extra = [wire_record("example.com", NS, 900, dns("ns.example.com"))]
        self.assertEqual(self.one(wire_packet("www.example.com", A, chain, extra)), [("www.example.com", CNAME, 0, "other.example.com", 300), ("other.example.com", A, 0, "192.0.2.1", 60)])
        self.assertEqual(self.one(wire_packet("www.example.com", A, [*chain, wire_record(b"\xc0\x2d", A, 60, bytes(4))]))[2:], [("other.example.com", A, 0, "0.0.0.0", 60)], "a name in a name")

    def test_wrong_place(self):
        """The start of a DnsPacket is always at a multiple of 16."""
        m = Machine(252)
        at = m.packet(wire_packet("www.example.com", A, [wire_record(b"\xc0\x0c", A, 60, bytes(4))]))
        copy = bytes(m.data[at - HEAP - 200 : at - HEAP + 300])
        self.assertEqual(len(list(m.read().packets())), 1)
        m.write(at - 200, bytes(500))
        m.new(b"xxx" + copy)
        self.assertEqual(list(m.read().packets()), [])

    def test_negative_answers(self):
        soa = [wire_record("example.com", SOA_, 300, RECORDS[SOA_][1])]
        ns = [wire_record("example.com", NS, 300, dns("ns.example.net"))]
        row = lambda result: [("x.example.com", MX, result, "", None)]
        self.assertEqual(self.one(wire_packet("x.example.com", MX, [], soa, 3)), row(2))
        self.assertEqual(self.one(wire_packet("x.example.com", MX, [], soa)), row(1))
        self.assertEqual(self.one(wire_packet("x.example.com", MX, code=2)), row(3))
        self.assertEqual(self.one(wire_packet("x.example.com", MX, code=5)), row(3))
        self.assertEqual(self.one(wire_packet("x.example.com", MX, [], ns)), [], "a referral")
        self.assertEqual(self.one(wire_packet("x.example.com", MX)), [], "says nothing")
        self.assertEqual(self.one(wire_packet("x.example.com", MX, [], soa, flags=0x8380)), [], "cut short")

    def test_names(self):
        for wire, text in ((wire_name("a b", "example"), "a\\032b.example"), (wire_name("a.b", "c\\d"), "a\\.b.c\\\\d"), (wire_name("\xc3\xbc", "Example"), "\\195\\188.Example"), (wire_name("_x-1"), "_x-1"), (b"\0", ".")):
            self.assertEqual([r[0] for r in self.one(wire_packet(wire, A, [wire_record(b"\xc0\x0c", A, 1, bytes(4))]))], [text])

    def test_not_a_reply(self):
        good = dict(name="www.example.com", kind=A, answers=[wire_record(b"\xc0\x0c", A, 60, bytes(4))])
        self.assertEqual(len(self.one(wire_packet(**good))), 1)
        for change in (dict(flags=0x0100), dict(flags=0x81C0), dict(questions=2), dict(klass=3), dict(kind=0), dict(flags=0xA180), dict(answers=[wire_record(b"\xc0\x0c", A, 60, bytes(3))[:-1]], others=()), dict(answers=[wire_record(b"\xc0\xff", A, 60, bytes(4))]), dict(answers=[wire_record(b"\xc0\x21", A, 60, bytes(4))])):
            wire = wire_packet(**{**good, **change})
            with self.subTest(change=change):
                got = self.one(wire)
                if "answers" in change and change["answers"][0].startswith(b"\xc0\x0c"):
                    self.assertEqual([r[3] for r in got], ["\\# 3 000000"] if got else [])
                else:
                    self.assertEqual(got, [])

    def test_partly_overwritten(self):
        wire = wire_packet("www.example.com", A, [wire_record(b"\xc0\x0c", A, 60, bytes(4))])
        self.assertEqual(self.one(wire, after=b"\0" * 9 + b"new data" + b"\0" * 90), [])
        for more, found in ((0, 0), (31, 0), (32, 1)):  # the image ends right after the packet
            m = Machine(252)
            end = m.packet(wire) + len(wire) + more
            memory = sddns.Memory([(HEAP, bytes(m.data[: end - HEAP]))])
            self.assertEqual(len(list(sddns.Resolved.fitting(memory, 252, BOOT, NOW).packets())), found)

    def test_cut_short_inside_a_record(self):
        for kind, data in ((TXT, b"\x05abc"), (HTTPS, b"\0\1\0\0\3\0\2\1"), (MX, b"\0"), (SOA_, dns("a.example") + dns("b.example") + b"\0\0"), (CNAME, b"\3ab")):
            with self.subTest(kind=kind):
                record = struct.pack(">HHIH", kind, 1, 60, len(data)) + data
                self.assertEqual(self.one(wire_packet("www.example.com", kind, [b"\xc0\x0c" + record])), [])

    def test_what_it_told_its_neighbours(self):
        """An mDNS reply that systemd made itself says nothing about a lookup."""
        wire = wire_packet("host.local", A, [wire_record(b"\xc0\x0c", A, 120, bytes(4))], flags=0x8400)
        self.assertEqual(self.one(wire, server=None), [])
        self.assertEqual(len(self.one(wire)), 1)

    def test_copies(self):
        def entry(name="a.example.com", received=None, source="reply packet", answer="192.0.2.1"):
            return sddns.Entry(0, name, A, 0, answer, source, SERVER, 60, received)

        new = lambda packets, known=(): len(sddns.SdDns.new_only(packets, known))
        in_use = [entry(received=100 * SEC, source="cache")]
        self.assertEqual(new([entry(received=100 * SEC + 5)], in_use), 0)
        self.assertEqual(new([entry(received=50 * SEC)], in_use), 1)
        self.assertEqual(new([entry()], in_use), 0)
        self.assertEqual(new([entry("A.example.com")], in_use), 0)
        self.assertEqual(new([entry(answer="192.0.2.2")], in_use), 1)
        self.assertEqual(new([entry(), entry()]), 1)
        self.assertEqual(new([entry(received=5 * SEC), entry(received=5 * SEC), entry(received=9 * SEC)]), 2)


class Plugin(unittest.TestCase):
    """The parts that talk to Volatility, with a pretended kernel."""

    def machine(self, version=252):
        m = Machine(version)
        soa = m.reply(m.record("example.com", SOA_, 60, ("soa", "a", "b", 1, 2, 3, 4, 60)))
        m.queue(lookup(m, "late.example.com", A, 200 * SEC), lookup(m, "early.example.com", TXT, 100 * SEC), m.item("gone.example.com", ANY, 0, soa, 360 * SEC, 2))
        m.packet(wire_packet("before.example.com", A, [wire_record(b"\xc0\x0c", A, 60, bytes([192, 0, 2, 9]))]), received=50 * SEC)
        return m

    def tasks(self, m, version=252, comm="systemd-resolve", missing=(), name="tk_core", container=False, broken_clock=0, damaged=False):
        """One process with a heap, a library and a stack that belongs to a file."""
        area = lambda start, size, name, file, flags: mock.Mock(vm_start=start, vm_end=start + size, vm_file=file, get_name=lambda *_: name, get_protection=lambda: flags)
        areas = [area(0x1000, 0x1000, f"/usr/lib/systemd/libsystemd-shared-{version}.so", 1, "r-x"), area(HEAP, len(m.data), "[heap]", 0, "rw-"), area(HEAP - 0x9000, 0x1000, "/x", 1, "rw-"), area(0x3000, 0x1000, None, 0, "r--")]
        if damaged:
            areas.insert(0, mock.Mock(get_name=mock.Mock(side_effect=exceptions.InvalidAddressException("layer", 0, "damaged"))))
        layer = mock.Mock()

        def mapping(start, size, ignore_errors):
            assert start == HEAP, "nobody needs the other areas"
            return ((a, 4096, a, 4096, "p") for a in range(start, start + size, 4096) if (a - HEAP) // 4096 not in missing)

        layer.mapping = mapping
        layer.read = lambda at, size: bytes(m.data[at - HEAP : at - HEAP + size])
        task = mock.Mock(pid=77, comm=comm, add_process_layer=lambda: "layer")
        task.mm.get_vma_iter = lambda: iter(areas)
        pair = lambda nanoseconds: types.SimpleNamespace(tv_sec=nanoseconds // 10**9, tv_nsec=nanoseconds % 10**9)
        ahead = 100 * SEC + 7 if container else 0  # the clock of a container can have its own start
        slept = 200 * SEC  # the machine was asleep for a while
        real = (BOOT + ahead + slept) * 1000
        clock = types.SimpleNamespace(offs_real=real, offs_boot=slept * 1000, wall_to_monotonic=pair(-real + 999 * broken_clock * 10**9), xtime_sec=(BOOT + ahead + NOW) // SEC)
        task.get_time_namespace = lambda: types.SimpleNamespace(offsets=types.SimpleNamespace(boottime=pair(ahead * 1000))) if container else None
        symbols = {name: types.SimpleNamespace(address=0x1000)}
        kernel = mock.Mock(has_symbol=symbols.__contains__, get_symbol=symbols.__getitem__)
        kernel.object = lambda kind, offset: {("timekeeper", 0x1008): clock}[kind, offset]
        return [task], types.SimpleNamespace(modules={"kernel": kernel}, layers={"layer": layer})

    def rows(self, m, carve=False, **more):
        tasks, context = self.tasks(m, **more)
        with mock.patch.object(sddns.pslist.PsList, "list_tasks", lambda *_: iter(tasks)), mock.patch.object(sddns.utility, "array_to_string", str):
            found = list(sddns.SdDns.list_entries(context, "kernel", None, carve))
            plugin = mock.Mock(context=context, config={"kernel": "kernel", "carve": carve}, list_entries=lambda *_: found, _when=sddns.SdDns._when)
            return found, [row for _, row in sddns.SdDns._generator(plugin)], list(sddns.SdDns.generate_timeline(plugin))

    def test_rows(self):
        for name, container in (("tk_core", False), ("timekeeper_data", False), ("tk_core", True)):
            with self.subTest(clock=name, container=container):
                self.check_rows(*self.rows(self.machine(), name=name, container=container)[1:])

    def check_rows(self, rows, line):
        time = lambda sec: datetime.datetime.fromtimestamp(BOOT // SEC + sec, datetime.timezone.utc)
        self.assertEqual([r[:10] for r in rows if r[4] == "answer"], [
            (77, time(100), "early.example.com", "TXT", "answer", RECORDS[TXT][2], 600, time(700), SERVER, "cache"),
            (77, time(200), "late.example.com", "A", "answer", "192.0.2.10", 600, time(800), SERVER, "cache")])
        gone = rows[-1]
        self.assertEqual(gone[1:5], (time(300), "gone.example.com", "ANY", "no such name"))
        self.assertIsInstance(gone[5], renderers.NotApplicableValue)
        self.assertIsInstance(gone[6], renderers.NotAvailableValue)
        self.assertEqual([(t[0], t[2]) for t in line], [
            (f"Process 77: early.example.com TXT {RECORDS[TXT][2]} from {SERVER}", time(100)),
            (f"Process 77: late.example.com A 192.0.2.10 from {SERVER}", time(200)),
            (f"Process 77: gone.example.com ANY no such name from {SERVER}", time(300))])

    def test_carve(self):
        self.assertEqual([r[2] for r in self.rows(self.machine(), carve=True)[1]], ["before.example.com", "early.example.com", "late.example.com", "gone.example.com"])

    def test_other_processes(self):
        self.assertEqual(self.rows(self.machine(), comm="bash")[1], [])

    def test_unreadable_answer(self):
        m = Machine(252)
        m.queue(m.item("a.example.com", A, HEAP + 0xFFFFF0, 0, 100 * SEC))
        ((_, received, name, _, _, answer, ttl, *_),) = self.rows(m)[1]
        self.assertEqual(name, "a.example.com")
        self.assertIsInstance(answer, renderers.UnreadableValue)
        self.assertIsInstance(received, renderers.NotAvailableValue)
        self.assertIsInstance(ttl, renderers.NotAvailableValue)

    def test_missing_pages_are_told(self):
        m = Machine(252)
        m.queue(*[lookup(m, f"n{n}.example.com", A, SEC) for n in range(60)])
        self.assertEqual([r[5] for r in self.rows(m)[1]], ["192.0.2.10"] * 60)
        with self.assertLogs(sddns.vollog, "WARNING") as log:
            rows = self.rows(m, missing={2})[1]
        self.assertLess(len(rows), 60)
        self.assertIn(f"{60 - len(rows)} or more records are not in the image", log.output[0])

    def test_a_damaged_area(self):
        """The other areas of the process are still read, and the plugin says that one is missing."""
        with self.assertLogs(sddns.vollog, "WARNING") as log:
            self.assertEqual([r[1:5] for r in self.rows(self.machine(), damaged=True)[1]], [r[1:5] for r in self.rows(self.machine())[1]])
        self.assertIn("1 areas can't be read", log.output[0])

    def test_the_end_of_the_clock(self):
        """The kernel's clock can be a minute late, but not more."""
        for later, shown in ((59, True), (62, False)):
            m = Machine(252)
            m.queue(lookup(m, "a.example.com", A, NOW + later * SEC))
            ((_, _, entry),) = self.rows(m)[0]
            self.assertEqual(entry.received is not None, shown)

    def test_clock_that_is_not_where_it_should_be(self):
        with self.assertLogs(sddns.vollog, "WARNING") as log:
            self.assertEqual(self.rows(self.machine(), broken_clock=1)[1], [])
        self.assertIn("clock", log.output[0])

    def test_new_version_is_told(self):
        m = Machine(262)
        m.queue(lookup(m, "a.example.com", A, SEC))
        with self.assertLogs(sddns.vollog, "WARNING") as log:
            self.assertEqual(len(self.rows(m, version=300)[1]), 1)
        self.assertIn("systemd 300 is not known", log.output[0])

    def test_columns(self):
        plugin = mock.Mock(_generator=lambda: iter(()))
        grid = sddns.SdDns.run(plugin)
        self.assertEqual([c.name for c in grid.columns], ["PID", "Received", "Name", "Type", "Result", "Answer", "TTL", "Runs out", "Server", "Source", "Offset"])


MUTANTS = [  # (text of the plugin, a mistake to put there)
    ("Layout(235, 0, 24, 32, 48,", "Layout(235, 0, 24, 32, 44,"),
    ("Layout(248, 24, 40, 48, 80,", "Layout(248, 24, 40, 40, 72,"),
    ("Layout(254, 24, 4, 48, 72,", "Layout(254, 24, 4, 40, 72,"),
    ("Layout(254,", "Layout(255,"),
    ("Layout(256,", "Layout(257,"),
    ("Layout(251,", "Layout(252,"),
    ("Layout(249,", "Layout(250,"),
    ("80, 160, 108, 184)", "80, 160, 108, 176)"),
    ("80, 0, 100, 168)", "80, 0, 104, 168)"),
    ("first >= 249 else", "first >= 251 else"),
    ("if self.layout.first < 251:", "if self.layout.first < 249:"),
    ("LONGEST = 2 * 3600", "LONGEST = 3 * 3600"),
    ("[10 if self.layout.reply else 30]", "[30]"),
    ("min(min(lifetimes) * SECOND, LONGEST)", "min(lifetimes) * SECOND"),
    ("min(min(lifetimes) * SECOND, LONGEST)", "min(lifetimes[0] * SECOND, LONGEST)"),
    ("self._reply(reply) if reply else [record]", "[record]"),
    ("if result and kind == SOA:", "if kind == 0:"),
    ("if not 0 < received <= self.now:", "if not 0 < received:"),
    ("if not 0 < received <= self.now:", "if received > self.now:"),
    ("expiry != UNSIGNED and", "False and"),
    ("self.boot + until > expiry", "until > expiry"),
    ("code != RESULT_CODES[result]", "False"),
    ("(record == 0) != (result > 0)", "False"),
    ("family not in (AF_INET, AF_INET6)", "False"),
    ("0 < until <= self.now + LONGEST", "0 < until"),
    ("klass != 1 or not kind:\n            raise ValueError(\"not a key\")", "not kind:\n            raise ValueError(\"not a key\")"),
    ("name or address + 16", "name"),
    ("[\\0-\\x1f\\x7f]", "[\\0]"),
    ("text.decode() or \".\"", "text.decode()"),
    (".lower(), own_kind)", ", own_kind)"),
    ("!= (name.lower(), kind)", "!= (own_name.lower(), kind)"),
    ("\"side record\" if record and layout.reply and not reply else \"cache\"", "\"cache\""),
    ("and layout.reply and not reply", "and not reply"),
    ("if address in seen:", "if len(seen) > 99:\n                return\n            if False:"),
    ("- 16 * place", "- 16 * place - 16"),
    ("1 << 32 < compare < 1 << 47", "True"),
    ("and count < MANY:", ":"),
    ("max(total - len(in_use), 0)", "0"),
    ("max(total - len(in_use), 0)", "total"),
    ("if place < count}", "}"),
    ("entries.keys() - in_use", "set()"),
    ("if entries[address].answer is None:", "if False:"),
    ("if not 0 < self.memory.number(address, 4) < MANY:", "if False:"),
    ("(?=..[\\x80-\\x87]", "(?=..."),
    ("[\\x00-\\x3f\\x80-\\xbf]", "."),
    ("\\xbf]\\x00\\x01)", "\\xbf]\\x00.)"),
    ("if klass != 1 or not kind:\n        raise ValueError(\"not a question\")", "if not kind:\n        raise ValueError(\"not a question\")"),
    ("if klass != 1 or not kind:\n        raise ValueError(\"not a question\")", "if klass != 1:\n        raise ValueError(\"not a question\")"),
    ("if packet[at : at + 32] != bytes(32):", "if False:"),
    ("records[:answers]", "records"),
    ("flags & 0x200 or", ""),
    ("all(record[1] != SOA for record in records)", "False"),
    ("{0: 1, 3: 2}.get(code, 3)", "{0: 1, 3: 2}.get(code, 2)"),
    ("if at >= before:", "if False:"),
    ("end = end or at + 2", "end = at + 2"),
    ("re.sub(r\"[^\\w-]\", escape, label, flags=re.A)", "label"),
    ("flags=re.A", "flags=0"),
    ("if odd[0] in \".\\\\\"", "if odd[0] in \".\""),
    ("c != 34", "True"),
    ("if size > len(data):", "if False:"),
    ("if at != end:", "if False:"),
    ("% 8 or at < layout.packet_size", "% 8 == 9 or at < layout.packet_size"),
    ("time if 0 < time <= self.now else None", "time"),
    ("elif family or not data[at + 3] & 0x80:", "elif family:"),
    ("source=\"reply packet\" if server else \"reply to a program\"", "source=\"reply packet\""),
    ("if entry.received is None and seen:", "if entry.received is None:"),
    ("if entry.received is None and seen:", "if False:"),
    ("abs(t - entry.received) < 2 * SECOND", "abs(t - entry.received) < 2"),
    ("abs(t - entry.received) < 2 * SECOND", "True"),
    ("entry.name.lower(), entry.kind, entry.result", "entry.name, entry.kind, entry.result"),
    ("name != \"systemd-resolve\" or", ""),
    ("if vma.vm_file or not", "if not"),
    ("== at:\n                    at, data", "== 0:\n                    at, data"),
    ("int(clock.xtime_sec + 60) * SECOND - int(boot)", "0"),
    ("int(clock.xtime_sec + 60)", "int(clock.xtime_sec)"),
    ("if abs(clock.offs_real // NANO + clock.wall_to_monotonic.tv_sec) > 1:", "if False:"),
    ("boot -= offset", "boot += offset"),
    ("clock.offs_real - clock.offs_boot", "clock.offs_real"),
    ("\"timekeeper_data\" if kernel.has_symbol(\"timekeeper_data\") else \"tk_core\"", "\"tk_core\""),
    ("key=lambda entry: (entry.received or 0, entry.name)", "key=lambda entry: entry.name"),
    ("None: renderers.UnreadableValue()", "None: renderers.NotAvailableValue()"),
    ("<= version <= NEWEST", "<= version"),
]


def mutants():
    """Every mistake has to make at least one test fail, or never come to an end. The plugin without a mistake has to pass."""

    def passes(number):
        source = SOURCE
        if number:
            old, new = MUTANTS[number - 1]
            assert old in source, f"not in the plugin: {old}"
            source = source.replace(old, new, 1)
        compile(source, "mutant", "exec")
        path = pathlib.Path(folder, f"sddns{number}.py")
        path.write_text(source, encoding="utf8")
        try:
            return not subprocess.run([sys.executable, "-X", "utf8", __file__, "-f"], env={**os.environ, "SDDNS_PLUGIN": str(path)}, capture_output=True, timeout=40).returncode
        except subprocess.TimeoutExpired:
            endless.append(number)
            return False

    endless = []
    with tempfile.TemporaryDirectory() as folder, concurrent.futures.ThreadPoolExecutor(max(2, (os.cpu_count() or 4) * 5 // 8)) as pool:
        unchanged, *missed = pool.map(passes, range(len(MUTANTS) + 1))
    for (old, new), miss in zip(MUTANTS, missed):
        if miss:
            print(f"NOT NOTICED  {old!r} -> {new!r}")
    print(f"unchanged plugin: {'passes' if unchanged else 'FAILS'}. {len(MUTANTS) - sum(missed)} of {len(MUTANTS)} mistakes noticed, {len(endless)} of them because the plugin never came to an end")
    return sum(missed) + (not unchanged)


if __name__ == "__main__":
    if "--mutants" in sys.argv:
        sys.exit(mutants())
    unittest.main()
