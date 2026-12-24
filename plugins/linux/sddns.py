# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""A module containing a plugin that lists the domains a Linux machine looked up, from
the memory of systemd-resolved.

systemd-resolved answers the DNS questions of the whole machine and keeps each answer
for up to two hours. Nothing of it is written to disk.

No debug files for systemd are needed. The places of the fields come from the source of
systemd 235 to 262, the version from the name of the library that the process uses. A
record is only shown when its parts agree with each other."""

import bisect
import dataclasses
import datetime
import ipaddress
import logging
import re
import struct
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins import timeliner
from volatility3.plugins.linux import pslist

vollog = logging.getLogger(__name__)

SECOND = 1_000_000  # systemd counts in microseconds
NANO = 1_000_000_000  # and the kernel in nanoseconds
LONGEST = 2 * 3600 * SECOND  # systemd keeps no answer longer than this
NEWEST = 262  # the last version of systemd that was compared with the layouts here
MANY = 1 << 20  # more records than any cache has, 4096 is usual
UNSIGNED = 2**64 - 1  # the expiry of a record without a DNSSEC signature
TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    13: "HINFO",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    29: "LOC",
    33: "SRV",
    35: "NAPTR",
    39: "DNAME",
    43: "DS",
    44: "SSHFP",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    50: "NSEC3",
    52: "TLSA",
    64: "SVCB",
    65: "HTTPS",
    99: "SPF",
    255: "ANY",
    257: "CAA",
}
ONE_NAME = (2, 5, 12, 39)  # the types whose data is only a name
SOA = 6
AF_INET, AF_INET6 = 2, 10
PARAMETERS = {1: "alpn", 3: "port", 4: "ipv4hint", 6: "ipv6hint"}  # of SVCB and HTTPS
RESULTS = ("answer", "no such record", "no such name", "server error")
RESULT_CODES = (0, 0, 3, 2)
BROKEN = (ValueError, IndexError, struct.error)  # data that does not hold together


@dataclasses.dataclass(frozen=True)
class Layout:
    """Where the fields are, from resolved-dns-cache.c, -rr.h and -packet.h."""

    first: int  # the first version of systemd with this layout
    # DnsCacheItem. Its type is at 0, its key at 8 and its record at 16
    reply: int  # all records of the reply, 0 when this version does not keep them
    code: int
    until: int
    family: int  # of the server's address, which comes right after it
    # DnsResourceRecord
    ttl: int
    expiry: int
    key: int
    unparsable: int
    data: int
    # DnsPacket. The data as it came over the network starts at the end of it
    packet_time: int  # 0 when this version does not keep it
    packet_family: int
    packet_size: int

    @property
    def queue(self) -> int:
        """The item's place in the queue of items that run out."""
        return self.family + 20


# version, then the item (4 numbers), the record (5) and the packet (3)
LAYOUTS = (
    Layout(235, 0, 24, 32, 48, 24, 32, 8, 48, 80, 0, 100, 168),
    Layout(248, 24, 40, 48, 80, 24, 32, 8, 48, 80, 160, 108, 184),
    Layout(249, 24, 4, 40, 64, 4, 8, 16, 34, 64, 112, 124, 176),
    Layout(251, 24, 4, 40, 64, 4, 8, 16, 34, 64, 112, 124, 176),
    Layout(254, 24, 4, 48, 72, 4, 8, 16, 34, 64, 112, 124, 176),
    Layout(256, 24, 4, 48, 72, 4, 8, 16, 34, 64, 112, 124, 176),
)


@dataclasses.dataclass
class Entry:
    address: int
    name: str
    kind: int
    result: int
    answer: Optional[str]  # None when it can't be read
    source: str
    server: Optional[str]
    ttl: Optional[int] = None
    received: Optional[int] = None  # microseconds since the start of the machine
    until: Optional[int] = None


class Memory:
    """The parts of a process that are in the image. Reading anything else is a
    ValueError."""

    def __init__(self, parts: Iterable[Tuple[int, bytes]]) -> None:
        self.parts = sorted(parts)
        self._starts = [start for start, _ in self.parts]

    def read(self, address: int, size: int, exact: bool = True) -> bytes:
        start, data = self.parts[bisect.bisect_right(self._starts, address) - 1]
        at = address - start
        found = data[at : at + size] if at >= 0 else b""
        if exact and len(found) != size:
            raise ValueError(f"{address:#x} is not in the image")
        return found

    def fields(self, address: int, form: str) -> Tuple:
        """Fields that stand one after the other, form as for the struct module."""
        return struct.unpack(form, self.read(address, struct.calcsize(form)))

    def number(self, address: int, size: int = 8) -> int:
        return int.from_bytes(self.read(address, size), "little")

    def name(self, address: int) -> str:
        """A domain name. systemd writes odd characters in it as \\ddd."""
        text, end, _ = self.read(address, 1024, exact=False).partition(b"\0")
        if not end or re.search(rb"[\0-\x1f\x7f]", text):
            raise ValueError("not a name")
        return text.decode() or "."

    def words(self) -> Iterator[Tuple[int, Tuple[int, ...]]]:
        for start, data in self.parts:
            yield start, struct.unpack_from(f"<{len(data) // 8}Q", data)


# DNS data as it comes over the network, printed the way resolvectl does


def quote(data: bytes) -> str:
    plain = (chr(c) if 32 <= c < 127 and c != 34 else f"\\{c:03}" for c in data)
    return '"' + "".join(plain) + '"'


def strings(data: bytes) -> Iterator[bytes]:
    """Splits texts that each have their length in front."""
    while data:
        size = 1 + data[0]
        if size > len(data):
            raise ValueError("the last text is cut short")
        yield data[1:size]
        data = data[size:]


def server_address(family: int, data: bytes) -> str:
    return str(ipaddress.ip_address(data[: 4 if family == AF_INET else 16]))


def service(priority: int, target: str, parameters: List[Tuple[int, bytes]]) -> str:
    """The data of an SVCB or HTTPS record."""
    out = [str(priority), target]
    for number, value in parameters:
        if number == 1:
            text = quote(b",".join(strings(value)))
        elif number == 3:
            text = str(int.from_bytes(value, "big"))
        elif number in (4, 6):
            size = 4 if number == 4 else 16
            hints = (value[i : i + size] for i in range(0, len(value), size))
            text = ",".join(str(ipaddress.ip_address(hint)) for hint in hints)
        else:
            text = quote(value)
        out.append(f"{PARAMETERS.get(number, f'key{number}')}={text}")
    return " ".join(out)


def escape(odd: re.Match) -> str:
    """One character of a name that is not a letter, digit, "-" or "_"."""
    return "\\" + (odd[0] if odd[0] in ".\\" else f"{ord(odd[0]):03}")


def unpack_name(packet: bytes, at: int) -> Tuple[str, int]:
    """A domain name and where the data after it starts."""
    labels, end, before = [], 0, at
    while size := packet[at]:
        if size >= 0xC0:  # the rest of the name stands earlier in the packet
            end = end or at + 2
            at = (size & 0x3F) << 8 | packet[at + 1]
            if at >= before:
                raise ValueError("a name can only point back")
            before = at
            continue
        label = packet[at + 1 : at + 1 + size].decode("latin-1")
        if size > 63 or len(label) != size or len(labels) == 127:
            raise ValueError("not a name")
        labels.append(re.sub(r"[^\w-]", escape, label, flags=re.A))
        at += size + 1
    return ".".join(labels) or ".", end or at + 1


def unpack_data(packet: bytes, at: int, size: int, kind: int) -> str:
    """The data of one record."""
    end = at + size
    data = packet[at:end]
    if (kind, size) in ((1, 4), (28, 16)):
        return str(ipaddress.ip_address(data))
    if kind in (16, 99):
        return " ".join(map(quote, strings(data)))
    if kind in ONE_NAME:
        text, at = unpack_name(packet, at)
    elif kind in (15, 33):
        form = ">H" if kind == 15 else ">3H"
        numbers = struct.unpack_from(form, packet, at)
        target, at = unpack_name(packet, at + struct.calcsize(form))
        text = " ".join(map(str, (*numbers, target)))
    elif kind == SOA:
        server, at = unpack_name(packet, at)
        contact, at = unpack_name(packet, at)
        numbers = struct.unpack_from(">5I", packet, at)
        text = " ".join(map(str, (server, contact, *numbers)))
        at += 20
    elif kind in (64, 65):
        priority = int.from_bytes(data[:2], "big")
        target, at = unpack_name(packet, at + 2)
        parameters = []
        while at < end:
            number, length = struct.unpack_from(">HH", packet, at)
            parameters.append((number, packet[at + 4 : at + 4 + length]))
            at += 4 + length
        text = service(priority, target, parameters)
    else:
        text, at = f"\\# {size} {data.hex()}", at + len(data)
    if at != end:
        raise ValueError("the data does not fill the record")
    return text


def unpack_reply(
    packet: bytes,
) -> Tuple[int, List[Tuple[str, int, Optional[int], str]]]:
    """The result and the records (name, type, lifetime, data) of a DNS reply."""
    _, flags, _, answers, *others = struct.unpack_from(">6H", packet)
    name, at = unpack_name(packet, 12)
    kind, klass = struct.unpack_from(">HH", packet, at)
    if klass != 1 or not kind:
        raise ValueError("not a question")
    at += 4
    records = []
    for _ in range(answers + sum(others)):
        owner, at = unpack_name(packet, at)
        rtype, _, ttl, size = struct.unpack_from(">HHIH", packet, at)
        at += 10
        records.append((owner, rtype, ttl, unpack_data(packet, at, size, rtype)))
        at += size
    # systemd clears the memory for a packet before it fills it. Anything after the end
    # was written later, and that may have changed the last record too
    if packet[at : at + 32] != bytes(32):
        raise ValueError("partly overwritten")
    if answers:
        return 0, records[:answers]
    code = flags & 15
    if not code and (flags & 0x200 or all(record[1] != SOA for record in records)):
        raise ValueError("cut short or a referral, so it answers nothing")
    return {0: 1, 3: 2}.get(code, 3), [(name, kind, None, "")]


class Resolved:
    """The DNS records in the memory of one systemd-resolved."""

    def __init__(self, memory: Memory, layout: Layout, boot: int, now: int) -> None:
        """
        Args:
            memory: the memory of the process
            layout: where the fields are
            boot: when the machine started, in microseconds since 1970
            now: when the image was made, in microseconds since the start
        """
        self.memory, self.layout, self.boot, self.now = memory, layout, boot, now

    @classmethod
    def fitting(
        cls, memory: Memory, version: Optional[int], boot: int, now: int
    ) -> "Resolved":
        """Takes the layout of this version of systemd. When the version is not in the
        image, it is the layout with which most records hold together."""
        known = [layout for layout in LAYOUTS if layout.first <= (version or 0)]
        tries = [cls(memory, x, boot, now) for x in known[-1:] or LAYOUTS]
        return max(
            tries,
            key=lambda one: sum(
                1 + (entry.answer is not None) + (entry.received is not None)
                for entry in one.cache()[0]
            ),
        )

    def _key(self, address: int) -> Tuple[str, int]:
        """Name and type of a DnsResourceKey."""
        count, klass, kind, name = self.memory.fields(address, "<IHHQ")
        if not count or klass != 1 or not kind:
            raise ValueError("not a key")
        return self.memory.name(name or address + 16), kind

    def _record(self, address: int) -> Tuple[str, int, int, int]:
        """Name, type, lifetime and end of the signature of a DnsResourceRecord."""
        if not 0 < self.memory.number(address, 4) < MANY:
            raise ValueError("nothing uses this record")
        name, kind = self._key(self.memory.number(address + self.layout.key))
        ttl = self.memory.number(address + self.layout.ttl, 4)
        return name, kind, ttl, self.memory.number(address + self.layout.expiry)

    def _chain(self, address: int, following: int) -> Iterator[int]:
        """The addresses in a linked list."""
        seen = set()
        while address:
            if address in seen:
                raise ValueError("the list has no end")
            seen.add(address)
            yield address
            address = self.memory.number(address + following)

    def _data(self, record: int, kind: int) -> str:
        """The data of a DnsResourceRecord."""
        memory, first = self.memory, self.layout.first
        at = record + self.layout.data
        if (
            kind not in TYPES
            or memory.number(record + self.layout.unparsable, 1) & 1
            or (kind in (35, 64, 65) and first < 256)
        ):  # systemd keeps the data as it came
            data = memory.read(*memory.fields(at, "<QQ"))
            return unpack_data(data, 0, len(data), kind)
        if kind in (1, 28):
            return str(ipaddress.ip_address(memory.read(at, 4 if kind == 1 else 16)))
        if kind in ONE_NAME:
            return memory.name(memory.number(at))
        if kind in (15, 33):
            name, numbers = (at, at + 8) if first >= 249 else (at + 8, at)
            target = memory.name(memory.number(name))
            numbers = memory.fields(numbers, "<H" if kind == 15 else "<3H")
            return " ".join(map(str, (*numbers, target)))
        if kind == SOA:
            server, contact, *numbers = memory.fields(at, "<QQ5I")
            names = memory.name(server), memory.name(contact)
            return " ".join(map(str, (*names, *numbers)))
        if kind in (16, 99):
            texts = self._chain(memory.number(at), 8)
            return " ".join(quote(memory.read(t + 24, memory.number(t))) for t in texts)
        if kind in (64, 65):
            priority, target, parameter = memory.fields(at, "<H6xQQ")
            parameters = [
                (memory.number(p, 2), memory.read(p + 32, memory.number(p + 8)))
                for p in self._chain(parameter, 16)
            ]
            return service(priority, memory.name(target), parameters)
        return "(not decoded)"

    def _reply(self, address: int) -> List[int]:
        """The addresses of all records of a reply (DnsAnswer)."""
        memory = self.memory
        if self.layout.first < 251:
            count = memory.number(address + 16)
            data = memory.read(address + 32, 24 * count)
            return [record for record, _ in struct.iter_unpack("<Q16s", data)]
        table = memory.number(address + 8)  # an OrderedSet, see systemd's hashmap.c
        if memory.number(table + 47, 1) & 4:
            start, count = memory.number(table + 8), memory.number(table + 36, 4)
        else:  # one item fits in the set itself
            start, count = table + 8, 1
        places = struct.iter_unpack("<QQ8x", memory.read(start, 24 * count))
        return [memory.number(key + 8) for key, value in places if key and key == value]

    def _received(self, result: int, record: int, reply: int, until: int) -> int:
        """When the answer came. systemd keeps only the moment when it runs out, this is
        its calculate_until() backwards."""
        if result == 3:
            lifetimes = [10 if self.layout.reply else 30]
        else:
            lifetimes = []
            records = self._reply(reply) if reply else [record]
            if record and record not in records:
                raise ValueError("the record is not in its reply")
            for address in records:
                _, kind, ttl, expiry = self._record(address)
                if expiry != UNSIGNED and self.boot + until > expiry - 5 * SECOND:
                    raise ValueError("cut short by the end of the signature")
                lifetimes.append(ttl)
                if result and kind == SOA:
                    minimum = address + self.layout.data + 32
                    lifetimes.append(self.memory.number(minimum, 4))
        received = until - min(min(lifetimes) * SECOND, LONGEST)
        if not 0 < received <= self.now:
            raise ValueError("not a time before the image was made")
        return received

    def _item(self, address: int) -> Entry:
        """One DnsCacheItem."""
        memory, layout = self.memory, self.layout
        result, key, record = memory.fields(address, "<I4xQQ")
        code = memory.number(address + layout.code, 4)
        until = memory.number(address + layout.until)
        family, server = memory.fields(address + layout.family, "<I16s")
        if (
            result >= len(RESULTS)
            or code != RESULT_CODES[result]
            or (record == 0) != (result > 0)
            or family not in (AF_INET, AF_INET6)
            or not 0 < until <= self.now + LONGEST
        ):
            raise ValueError("not an item of the cache")
        name, kind = self._key(key)
        reply = memory.number(address + layout.reply) if layout.reply else 0
        entry = Entry(
            address,
            name,
            kind,
            result,
            answer=None if record else "",
            until=until,
            server=server_address(family, server),
            source="side record" if record and layout.reply and not reply else "cache",
        )
        try:
            if record:
                own_name, own_kind, ttl, _ = self._record(record)
                if (own_name.lower(), own_kind) != (name.lower(), kind):
                    raise ValueError("the record belongs to another question")
                entry.ttl = ttl
                entry.answer = self._data(record, kind)
            if record or reply or result == 3:
                entry.received = self._received(result, record, reply, until)
        except BROKEN as why:
            vollog.debug(f"{name} at {address:#x} is incomplete: {why}")
        return entry

    def cache(self) -> Tuple[List[Entry], int]:
        """The records in the cache, and how many more there are at least.

        Each cache has a queue (Prioq) of its items, in the order in which they run out.
        An item knows its own place in it. When the queue lists the item at that place,
        the item is in use. The memory of an item that was removed can stay as it was,
        so all others are "maybe old"."""
        entries: Dict[int, Entry] = {}
        tables: Dict[int, Dict[int, int]] = {}
        for start, words in self.memory.words():
            for i, (item, field) in enumerate(zip(words, words[1:])):
                if item and field - item == self.layout.queue:
                    try:
                        place = self.memory.number(field, 4)
                        entries[item] = self._item(item)
                    except BROKEN:
                        continue
                    tables.setdefault(start + 8 * i - 16 * place, {})[place] = item
        in_use, total = set(), 0
        for _, words in self.memory.words():
            for compare, count, table in zip(words, words[1:], words[2:]):
                count &= 0xFFFFFFFF
                # A queue starts with a pointer to code
                if table in tables and 1 << 32 < compare < 1 << 47 and count < MANY:
                    items = tables[table].items()
                    in_use |= {item for place, item in items if place < count}
                    total += count
        for address in entries.keys() - in_use:
            entries[address].source = "maybe old"
            if entries[address].answer is None:
                del entries[address]
        return list(entries.values()), max(total - len(in_use), 0)

    def packets(self) -> Iterator[Entry]:
        """The replies as they came over the network, in use or not, and those that
        systemd-resolved sent to programs on this machine."""
        layout = self.layout
        # The header of a reply with one question. The bit that has no use must be 0
        header = re.compile(rb"(?=..[\x80-\x87][\x00-\x3f\x80-\xbf]\x00\x01)", re.S)
        for start, data in self.memory.parts:
            for match in header.finditer(data):
                at = match.start()
                if (start + at) % 8 or at < layout.packet_size:
                    continue
                try:
                    result, records = unpack_reply(data[at : at + 65536])
                except BROKEN:
                    continue
                packet = data[at - layout.packet_size : at]
                family, sender = struct.unpack_from(
                    "<I4x16s", packet, layout.packet_family
                )
                received = server = None
                if family in (AF_INET, AF_INET6):
                    server = server_address(family, sender)
                    if layout.packet_time:
                        (time,) = struct.unpack_from("<Q", packet, layout.packet_time)
                        received = time if 0 < time <= self.now else None
                elif family or not data[at + 3] & 0x80:
                    continue  # overwritten, or what it told a neighbour about itself
                for name, kind, ttl, answer in records:
                    yield Entry(
                        start + at,
                        name,
                        kind,
                        result,
                        answer,
                        ttl=ttl,
                        received=received,
                        server=server,
                        source="reply packet" if server else "reply to a program",
                    )


class SdDns(plugins.PluginInterface, timeliner.TimeLinerInterface):
    """Lists the domains a machine looked up, from the memory of systemd-resolved."""

    _required_framework_version = (2, 11, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.VersionRequirement(
                name="timeliner",
                component=timeliner.TimeLinerInterface,
                version=(1, 0, 0),
            ),
            requirements.ListRequirement(
                name="pid",
                description="Filter on specific process IDs",
                element_type=int,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="carve",
                description="Also list the replies as they came over the network, "
                "which can be older than the cache",
                optional=True,
                default=False,
            ),
        ]

    @staticmethod
    def read_process(
        context: interfaces.context.ContextInterface,
        task: interfaces.objects.ObjectInterface,
    ) -> Tuple[Memory, Optional[int]]:
        """The writable memory of a process that belongs to no file, and the version of
        systemd."""
        layer = context.layers[task.add_process_layer()]
        parts: List[Tuple[int, bytes]] = []
        version, lost = None, 0
        for vma in task.mm.get_vma_iter():
            try:
                name = vma.get_name(context, task) or ""
                if match := re.search(r"libsystemd-shared-(\d+)", name):
                    version = int(match[1])
                if vma.vm_file or not vma.get_protection().startswith("rw"):
                    continue
                start = int(vma.vm_start)
                size = int(vma.vm_end) - start
            except exceptions.InvalidAddressException:
                lost += 1
                continue
            for at, length, *_ in layer.mapping(start, size, ignore_errors=True):
                data = layer.read(at, length)
                if parts and parts[-1][0] + len(parts[-1][1]) == at:
                    at, data = parts[-1][0], parts.pop()[1] + data
                parts.append((at, data))
        if lost:
            vollog.warning(f"Process {task.pid}: {lost} areas can't be read")
        return Memory(parts), version

    @staticmethod
    def read_clock(
        context: interfaces.context.ContextInterface,
        kernel_module_name: str,
        task: interfaces.objects.ObjectInterface,
    ) -> Tuple[int, int]:
        """When the clock of a process started, in microseconds since 1970, and how far
        it was when the image was made."""
        kernel = context.modules[kernel_module_name]
        # The clock comes after a counter. Neither symbol has a type when the symbol
        # file was made from BTF. The first one is there since Linux 6.17
        name = "timekeeper_data" if kernel.has_symbol("timekeeper_data") else "tk_core"
        clock = kernel.object("timekeeper", kernel.get_symbol(name).address + 8)
        if abs(clock.offs_real // NANO + clock.wall_to_monotonic.tv_sec) > 1:
            raise ValueError("the kernel's clock is not where it should be")
        boot = (clock.offs_real - clock.offs_boot) // 1000
        if namespace := task.get_time_namespace():
            offset = namespace.offsets.boottime
            boot -= offset.tv_sec * SECOND + offset.tv_nsec // 1000
        # The kernel does not keep its clock up to date while nothing happens
        return int(boot), int(clock.xtime_sec + 60) * SECOND - int(boot)

    @classmethod
    def list_entries(
        cls,
        context: interfaces.context.ContextInterface,
        kernel_module_name: str,
        pids: Optional[List[int]] = None,
        carve: bool = False,
    ) -> Iterator[Tuple[int, int, Entry]]:
        """The process ID, the start of its clock, and one DNS record."""
        for task in pslist.PsList.list_tasks(
            context, kernel_module_name, pslist.PsList.create_pid_filter(pids)
        ):
            try:
                name = utility.array_to_string(task.comm)
                if name != "systemd-resolve" or not task.mm:
                    continue
                memory, version = cls.read_process(context, task)
                boot, now = cls.read_clock(context, kernel_module_name, task)
            except (exceptions.InvalidAddressException, ValueError) as why:
                vollog.warning(f"Process {task.pid} can't be read: {why}")
                continue
            if version and not LAYOUTS[0].first <= version <= NEWEST:
                vollog.warning(f"Process {task.pid}: systemd {version} is not known")
            resolved = Resolved.fitting(memory, version, boot, now)
            entries, lost = resolved.cache()
            if lost:
                vollog.warning(
                    f"Process {task.pid}: {lost} or more records are not in the image"
                )
            if carve:
                entries += cls.new_only(resolved.packets(), entries)
            entries.sort(key=lambda entry: (entry.received or 0, entry.name))
            for entry in entries:
                yield int(task.pid), boot, entry

    @staticmethod
    def new_only(packets: Iterable[Entry], known: Iterable[Entry]) -> List[Entry]:
        """Leaves out what is in the cache already, and copies of the same reply."""
        times: Dict[Tuple, List[Optional[int]]] = {}
        out = []
        for entry in [*known, *packets]:
            what = (entry.name.lower(), entry.kind, entry.result, entry.answer)
            seen = times.setdefault(what, [])
            if entry.source.startswith("reply"):
                if entry.received is None and seen:
                    continue
                if any(t and abs(t - entry.received) < 2 * SECOND for t in seen):
                    continue
                out.append(entry)
            seen.append(entry.received)
        return out

    @staticmethod
    def _when(boot: int, time: Optional[int]) -> Optional[datetime.datetime]:
        start = datetime.datetime.fromtimestamp(0, datetime.timezone.utc)
        return time and start + datetime.timedelta(microseconds=boot + time)

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        absent = renderers.NotAvailableValue()
        no_answer = {
            None: renderers.UnreadableValue(),
            "": renderers.NotApplicableValue(),
        }
        for pid, boot, entry in self.list_entries(
            self.context,
            self.config["kernel"],
            self.config.get("pid"),
            self.config.get("carve"),
        ):
            yield 0, (
                pid,
                self._when(boot, entry.received) or absent,
                entry.name,
                TYPES.get(entry.kind, f"TYPE{entry.kind}"),
                RESULTS[entry.result],
                no_answer.get(entry.answer, entry.answer),
                absent if entry.ttl is None else entry.ttl,
                self._when(boot, entry.until) or absent,
                entry.server or absent,
                entry.source,
                format_hints.Hex(entry.address),
            )

    def generate_timeline(self):
        for pid, boot, entry in self.list_entries(self.context, self.config["kernel"]):
            if entry.received:
                yield (
                    f"Process {pid}: {entry.name} {TYPES.get(entry.kind, entry.kind)} "
                    f"{entry.answer or RESULTS[entry.result]} from {entry.server}",
                    timeliner.TimeLinerType.CREATED,
                    self._when(boot, entry.received),
                )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Received", datetime.datetime),
                ("Name", str),
                ("Type", str),
                ("Result", str),
                ("Answer", str),
                ("TTL", int),
                ("Runs out", datetime.datetime),
                ("Server", str),
                ("Source", str),
                ("Offset", format_hints.Hex),
            ],
            self._generator(),
        )
