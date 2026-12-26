"""Parser for 'show dlep neighbor' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dlep_neighbor import ShowDlepNeighborResultWithNulls

NeighborSid = Annotated[str, SchemaDoc("Neighbor ID from the SID field.")]
NeighborField = Annotated[
    str,
    SchemaDoc(
        "Neighbor field name or metric label, such as `remote_mac` or `RLQ RX Metric`."
    ),
]


class DlepNeighborBlock(TypedDict):
    """DLEP neighbors for one interface."""

    interface: str
    local_ip: NotRequired[
        Annotated[str, SchemaDoc("Local IP address and port separated by a colon.")]
    ]
    socket: NotRequired[int]
    neighbors: dict[NeighborSid, dict[NeighborField, str]]


class ShowDlepNeighborResult(TypedDict):
    """Schema for 'show dlep neighbor' parsed output."""

    blocks: dict[LocalInterface, DlepNeighborBlock]


_IF_RE = re.compile(
    r"^DLEP Neighbors for Interface\s+(.+)$",
    re.I | re.M,
)
_LOCAL_RE = re.compile(
    rf"^DLEP Local IP=(?P<ip>{CELL})(?:\s+Sock=(?P<sock>{CELL}))?$",
    re.I,
)
_SID_RE = re.compile(
    r"^SID=(?P<sid>\d+)\s+Remote End-point MAC_Address=(?P<mac>\S+)\s*$",
    re.I,
)
_ADDR_RE = re.compile(
    rf"DLEP Remote IP\s*:\s*({CELL})?\s+DLEP Remote IPv6 LL\s*:\s*({CELL})?",
    re.I,
)
_KV_RE = re.compile(r"^\s{2}(.+?):\s+(.*)$")


class _DlepNeighborChunk:
    """Parse one DLEP neighbor interface chunk."""

    __slots__ = ("iface", "local", "socket", "neighbors", "current")

    def __init__(self, iface: str) -> None:
        self.iface = iface
        self.local: str | None = None
        self.socket: int | None = None
        self.neighbors: dict[str, dict[str, str]] = {}
        self.current: dict[str, str] | None = None

    def feed(self, line: str) -> None:
        s = line.rstrip()
        if not s.strip():
            return
        st = s.strip()
        if self._feed_local(st):
            return
        if self._feed_sid(st):
            return
        if self._feed_addr(st):
            return
        self._feed_kv(s)

    def _feed_local(self, st: str) -> bool:
        lm = _LOCAL_RE.match(st)
        if not lm:
            return False
        if self.local is not None or self.socket is not None:
            raise ValueError(f"Duplicate DLEP endpoint: {st}")
        if not is_placeholder(lm["ip"]):
            self.local = lm["ip"]
        if lm["sock"] and lm["sock"].isdecimal():
            self.socket = int(lm["sock"])
        return True

    def _feed_sid(self, st: str) -> bool:
        sm = _SID_RE.match(st)
        if not sm:
            return False
        sid = sm.group("sid")
        self.current = {"sid": sid}
        if not is_placeholder(sm["mac"]):
            self.current["remote_mac"] = sm["mac"]
        add(self.neighbors, sid, self.current, st)
        return True

    def _feed_addr(self, st: str) -> bool:
        am = _ADDR_RE.search(st)
        if not am or self.current is None:
            return False
        for key, value in zip(
            ("dlep_remote_ip", "dlep_remote_ipv6_ll"), am.groups(), strict=True
        ):
            if value and not is_placeholder(value):
                add(self.current, key, value, st)
        return True

    def _feed_kv(self, s: str) -> None:
        km = _KV_RE.match(s)
        if not km or self.current is None:
            return
        key, value = km[1].strip(), km[2].strip()
        check = value
        if key.endswith(" Metric"):
            check = re.sub(r"(?:^| )(?:bps|microseconds)$", "", value)
        if is_placeholder(check):
            return
        if key == "Associated virtual access interface":
            value = canonical_interface_name(value, os=OS.CISCO_IOSXE)
        add(self.current, key, value, s)

    def build(self) -> DlepNeighborBlock | None:
        if not self.local and self.socket is None and not self.neighbors:
            return None
        block = DlepNeighborBlock(interface=self.iface, neighbors=self.neighbors)
        if self.local is not None:
            block["local_ip"] = self.local
        if self.socket is not None:
            block["socket"] = self.socket
        return block


def _parse_dlep_neighbor_block(text: str, iface: str) -> DlepNeighborBlock | None:
    chunk = _DlepNeighborChunk(iface)
    # A damaged SID line can make the next address look like a duplicate.
    # Include its endpoint heading when reporting the conflicting fields.
    endpoint = ""
    for line in text.splitlines():
        if "Remote End-point MAC_Address=" in line:
            endpoint = line.strip()
        try:
            chunk.feed(line)
        except ValueError as exc:
            raise ValueError(f"{exc} (interface {iface}, {endpoint})") from exc
    return chunk.build()


@register(
    OS.CISCO_IOSXE,
    rf"show dlep neighbors (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show dlep neighbors <interface>",
)
@register(OS.CISCO_IOSXE, "show dlep neighbors")
@register(OS.CISCO_IOSXE, "show dlep neighbor")
class ShowDlepNeighborParser(
    BaseParser[ShowDlepNeighborResult, "ShowDlepNeighborResultWithNulls"]
):
    """Parser for 'show dlep neighbor' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowDlepNeighborResult:
        """Parse 'show dlep neighbor' output."""
        matches = list(_IF_RE.finditer(output))
        blocks: dict[str, DlepNeighborBlock] = {}
        for i, m in enumerate(matches):
            iface = canonical_interface_name(m.group(1).strip(), os=OS.CISCO_IOSXE)
            start = m.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(output)
            chunk = output[start:end]
            b = _parse_dlep_neighbor_block(chunk, iface)
            if b:
                add(blocks, iface, b, m[0])
        if not blocks:
            msg = "No DLEP neighbor blocks parsed"
            raise ValueError(msg)
        return {"blocks": blocks}
