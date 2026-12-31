"""Parser for Junos 'show mpls lsp name' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._mpls_fields import (
    insert,
    junos_lines,
    read_fields,
    store_fields,
)
from muninn.parsers.juniper_junos._rsvp_sessions import (
    Destination,
    Direction,
    LspName,
    SessionEntry,
    SessionTotals,
    sections,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    SchemaDoc,
    SourceAddress,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_mpls_lsp_name import (
        ShowMplsLspNameResultWithNulls,
    )


FrrDirection = Annotated[str, SchemaDoc("Enhanced FRR direction.")]


class EnhancedFrr(TypedDict, total=False):
    """Enhanced fast reroute status in one direction."""

    status: str
    reason: str
    refresh_seconds: int


class Message(TypedDict, total=False):
    """PATH or RESV message exchange with an adjacent hop."""

    address: str
    interface: str
    packets: int
    entropy_label: str
    handle: str
    state: str
    message_id: int
    epoch: int


class Tspec(TypedDict, total=False):
    """Traffic specification, including the m and M packet parameters."""

    rate_bps: int
    size_bps: int
    peak_bps: int | str
    minimum_policed_unit: int
    maximum_packet_size: int


class LspEntry(SessionEntry, total=False):
    """RSVP signaling, path, and route details for a named LSP."""

    lsp_path: str
    suggested_label_received: int | str
    suggested_label_sent: int | str
    recovery_label_received: int | str
    recovery_label_sent: int | str
    time_left: int | str
    since: str
    tspec: Tspec
    sender_port: int
    receiver_port: int
    protocol: int | str
    enhanced_frr: dict[FrrDirection, EnhancedFrr]
    path_received: Message
    path_sent: Message
    resv_received: Message
    resv_sent: Message
    adspec_received_mtu: int
    adspec_sent_mtu: int
    explicit_route: list[str]
    record_route: list[str]


class LspDirection(SessionTotals):
    """Named LSPs by destination, source, and name."""

    sessions: dict[Destination, dict[SourceAddress, dict[LspName, LspEntry]]]


class ShowMplsLspNameResult(TypedDict):
    """Matching LSPs with the totals printed for each direction."""

    directions: dict[Direction, LspDirection]


_FROM = re.compile(
    rf"From: ({IPV4_ADDRESS}), LSPstate: (?P<state>[^,]+), "
    r"ActiveRoute: (?P<active_route>\S+)"
)
_NAME = re.compile(r"LSPname: (\S+), LSPpath: (.+)")
_TSPEC = re.compile(
    r"Tspec: rate (?P<rate_bps>\S+)bps size (?P<size_bps>\S+)bps "
    r"peak (?P<peak_bps>\S+)bps m (?P<minimum_policed_unit>\S+) "
    r"M (?P<maximum_packet_size>\S+)"
)
_FRR = re.compile(
    r"Enhanced FRR: (?P<status>.+?) \((\S+)\), Reason: (?P<reason>.+), "
    r"Refresh: (?P<refresh_seconds>\S+) secs"
)
_MESSAGE = re.compile(
    rf"(PATH rcvfrom|PATH sentto|RESV rcvfrom): (?P<address>{IPV4_ADDRESS}) "
    r"\((?P<interface>\S+)\) (?P<packets>\S+) pkts"
    r"(?:, Entropy label: (?P<entropy_label>\S+))?"
)
_MESSAGE_KEYS = {
    "PATH rcvfrom": "path_received",
    "PATH sentto": "path_sent",
    "RESV rcvfrom": "resv_received",
    "RESV": "resv_sent",
}
_MESSAGE_INFO = re.compile(
    r"(?:incoming message handle: (?P<handle>.+?)|"
    r"outgoing message state: (?P<state>.+?)), "
    r"Message ID: (?P<message_id>\S+), Epoch: (?P<epoch>\S+)"
)
_FIELDS = (
    re.compile(
        r"Suggested label received: (?P<suggested_label_received>\S+), "
        r"Suggested label sent: (?P<suggested_label_sent>\S+)"
    ),
    re.compile(
        r"Recovery label received: (?P<recovery_label_received>\S+), "
        r"Recovery label sent: (?P<recovery_label_sent>\S+)"
    ),
    re.compile(
        r"Resv style: (?P<style>[^,]+), Label in: (?P<label_in>\S+), "
        r"Label out: (?P<label_out>\S+)"
    ),
    re.compile(r"Time left:\s+(?P<time_left>\S+), Since: (?P<since>.+)"),
    re.compile(
        r"Port number: sender (?P<sender_port>\S+) receiver (?P<receiver_port>\S+) "
        r"protocol (?P<protocol>\S+)"
    ),
    re.compile(
        r"Adspec: received MTU (?P<adspec_received_mtu>\S+) sent MTU "
        r"(?P<adspec_sent_mtu>\S+)"
    ),
)
_ROUTE = re.compile(r"(Explct|Record) route:\s+(.+)")
_HOP = re.compile(rf"{IPV4_ADDRESS}|<self>")


def _route(lines: list[str], index: int, route: re.Match[str]) -> tuple[list[str], int]:
    hops = route[2].split()
    if not all(_HOP.fullmatch(hop) for hop in hops):
        raise ValueError(f"Invalid route: {lines[index]}")
    index += 1
    while index < len(lines) and all(
        _HOP.fullmatch(hop) for hop in lines[index].split()
    ):
        hops.extend(lines[index].split())
        index += 1
    return hops, index


def _message(lines: list[str], index: int, fields: dict[str, object]) -> int:
    line = lines[index]
    message: dict[str, object] = {}
    if row := _MESSAGE.fullmatch(line):
        key = _MESSAGE_KEYS[row[1]]
        store_fields(message, row, Message)
    else:
        # Extensive output labels the outgoing reservation simply "RESV".
        key = _MESSAGE_KEYS[line]
    index += 1
    if index < len(lines) and (info := _MESSAGE_INFO.fullmatch(lines[index])):
        if key.endswith("_received") != (info["handle"] is not None):
            raise ValueError(f"Unexpected message direction: {lines[index]}")
        store_fields(message, info, Message)
        index += 1
    if message:
        insert(fields, key, message, line)
    return index


def _details(lines: list[str], entry: LspEntry) -> None:
    fields = cast(dict[str, object], entry)
    index = 0
    while index < len(lines):
        line = lines[index]
        if route := _ROUTE.fullmatch(line):
            key = "explicit_route" if route[1] == "Explct" else "record_route"
            hops, index = _route(lines, index, route)
            insert(fields, key, hops, line)
            continue
        if line == "RESV" or _MESSAGE.fullmatch(line):
            index = _message(lines, index, fields)
            continue
        if frr := _FRR.fullmatch(line):
            settings = EnhancedFrr()
            store_fields(cast(dict[str, object], settings), frr, EnhancedFrr)
            insert(entry.setdefault("enhanced_frr", {}), frr[2], settings, line)
        elif ts := _TSPEC.fullmatch(line):
            spec: dict[str, object] = {}
            store_fields(spec, ts, Tspec)
            insert(fields, "tspec", spec, line)
        else:
            read_fields(fields, line, _FIELDS, LspEntry)
        index += 1


def _add_session(result: LspDirection, rows: list[str]) -> None:
    if len(rows) < 3 or not re.fullmatch(IPV4_ADDRESS, rows[0]):
        raise ValueError(f"Invalid LSP header: {rows[:3]}")
    source = _FROM.fullmatch(rows[1])
    name = _NAME.fullmatch(rows[2])
    if not source or not name:
        raise ValueError(f"Invalid LSP identifiers: {rows[1:3]}")
    entry = LspEntry()
    store_fields(cast(dict[str, object], entry), source, LspEntry)
    if populated(name[2]):
        entry["lsp_path"] = name[2]
    _details(rows[3:], entry)
    paths = result["sessions"].setdefault(rows[0], {}).setdefault(source[1], {})
    insert(paths, name[1], entry, rows[2])


def _direction(totals: SessionTotals, rows: list[str]) -> LspDirection:
    result = LspDirection(**totals, sessions={})
    # A wrapped route can also be a lone address. Only a destination precedes From.
    start = 0
    for index in range(1, len(rows) - 1):
        if rows[index + 1].startswith("From:") and re.fullmatch(
            IPV4_ADDRESS, rows[index]
        ):
            _add_session(result, rows[start:index])
            start = index
    if rows:
        _add_session(result, rows[start:])
    elif totals.get("total_displayed", totals.get("session_count")) != 0:
        raise ValueError("Missing displayed LSPs")
    return result


@register(
    OS.JUNIPER_JUNOS,
    r"show mpls lsp name (?P<lsp_name>[^\s|]+) detail",
    doc_template="show mpls lsp name <lsp-name> detail",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show mpls lsp name (?P<lsp_name>[^\s|]+) extensive",
    doc_template="show mpls lsp name <lsp-name> extensive",
)
class ShowMplsLspNameParser(
    BaseParser[ShowMplsLspNameResult, "ShowMplsLspNameResultWithNulls"]
):
    """Parse Junos 'show mpls lsp name' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsLspNameResult:
        """Parse named paths with wrapped routes and optional message details."""
        lines = junos_lines(output, r"show mpls lsp name \S+ (?:detail|extensive)")
        directions: dict[str, LspDirection] = {}
        for direction, totals, rows in sections(lines, "LSP"):
            insert(directions, direction, _direction(totals, rows), direction)
        if not directions:
            raise ValueError("No LSP sections found")
        return ShowMplsLspNameResult(directions=directions)
