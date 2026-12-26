"""Parser for Junos 'show bfd session' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._mpls_fields import (
    insert,
    junos_lines,
    read_fields,
    store_fields,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AreaId,
    InterfaceName,
    NeighborAddress,
    SchemaDoc,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_bfd_session import (
        ShowBfdSessionResultWithNulls,
    )

ClientName = Annotated[str, SchemaDoc("BFD client protocol.")]
Realm = Annotated[str, SchemaDoc("Client protocol realm.")]


class ClientIntervals(TypedDict, total=False):
    """Intervals requested by a BFD client."""

    tx_interval: float
    rx_interval: float


class BfdClient(TypedDict, total=False):
    """A direct request or requests qualified by realm and area."""

    intervals: ClientIntervals
    realms: dict[Realm, dict[AreaId, ClientIntervals]]


class BfdSessionEntry(TypedDict, total=False):
    """Session timers, diagnostics, and optional extensive information."""

    state: str
    detect_time: float
    transmit_interval: float
    multiplier: int
    clients: dict[ClientName, BfdClient]
    session_up_time: str
    session_down_time: str
    previous_up_time: str
    local_diagnostic: str
    remote_diagnostic: str
    remote_state: str
    version: int
    session_type: str
    min_async_interval: float
    min_slow_interval: float
    adaptive_async_tx_interval: float
    adaptive_async_rx_interval: float
    local_min_tx_interval: float
    local_min_rx_interval: float
    local_multiplier: int
    remote_min_tx_interval: float
    remote_min_rx_interval: float
    remote_multiplier: int
    local_discriminator: int
    remote_discriminator: int
    echo_mode: str
    remote_control_plane_independent: bool
    session_id: str


class BfdPeer(TypedDict, total=False):
    """Sessions for a peer with and without a printed interface."""

    interfaces: dict[InterfaceName, BfdSessionEntry]
    without_interface: BfdSessionEntry


class ShowBfdSessionResult(TypedDict):
    """BFD sessions by peer and the cumulative totals printed below them."""

    sessions: dict[NeighborAddress, BfdPeer]
    total_sessions: NotRequired[int]
    total_clients: NotRequired[int]
    cumulative_transmit_rate_pps: NotRequired[float]
    cumulative_receive_rate_pps: NotRequired[float]


_ROW = re.compile(rf"({IPV4_ADDRESS})\s+(?P<state>\S+)((?:\s+\S+){{0,4}})")
_CLIENT = re.compile(
    r"Client (\S+)(?: realm (\S+) Area (\S+))?, "
    r"TX interval (?P<tx_interval>\S+), RX interval (?P<rx_interval>\S+)"
)
_DETAILS = (
    re.compile(r"Session up time (?P<session_up_time>.+)"),
    re.compile(
        r"Session down time (?P<session_down_time>[^,]+)"
        r"(?:, previous up time (?P<previous_up_time>.+))?"
    ),
    re.compile(
        r"Local diagnostic (?P<local_diagnostic>.+?), remote diagnostic "
        r"(?P<remote_diagnostic>.+)"
    ),
    re.compile(r"Remote state (?P<remote_state>\S+), version (?P<version>\S+)"),
    re.compile(r"Session type: (?P<session_type>.+)"),
    re.compile(
        r"Min async interval (?P<min_async_interval>\S+), min slow "
        r"interval (?P<min_slow_interval>\S+)"
    ),
    re.compile(
        r"Adaptive async TX interval (?P<adaptive_async_tx_interval>\S+), "
        r"RX interval (?P<adaptive_async_rx_interval>\S+)"
    ),
    re.compile(
        r"Local min TX interval (?P<local_min_tx_interval>\S+), "
        r"minimum RX interval (?P<local_min_rx_interval>\S+), multiplier "
        r"(?P<local_multiplier>\S+)"
    ),
    re.compile(
        r"Remote min TX interval (?P<remote_min_tx_interval>\S+), "
        r"min RX interval (?P<remote_min_rx_interval>\S+), multiplier "
        r"(?P<remote_multiplier>\S+)"
    ),
    re.compile(
        r"Local discriminator (?P<local_discriminator>\S+), remote "
        r"discriminator (?P<remote_discriminator>\S+)"
    ),
    re.compile(r"Echo mode (?P<echo_mode>.+)"),
    re.compile(r"Session ID:\s+(?P<session_id>\S+)"),
)
_TOTALS = re.compile(
    r"(?P<total_sessions>\S+) sessions, (?P<total_clients>\S+) clients"
)
_RATES = re.compile(
    r"Cumulative transmit rate (?P<cumulative_transmit_rate_pps>\S+) pps, "
    r"cumulative receive rate (?P<cumulative_receive_rate_pps>\S+) pps"
)


def _rows(lines: list[str]) -> Iterator[str]:
    for index, line in enumerate(lines):
        # Even with sanitized addresses, the interface starts beyond State.
        if (row := _ROW.fullmatch(line)) and row.start("state") >= 31:
            start = row.start("state")
            state = start - 10 if start < 41 else 25
            line = line[:state] + "-" + line[state + 1 :]
        if re.fullmatch(rf"{IPV4_ADDRESS}\s+\S+\s+[A-Za-z]\S*\d", line):
            # A down session can end at Interface. Only join wrapped timers.
            if index + 1 < len(lines) and all(
                re.fullmatch(r"\d+(?:\.\d+)?", token) or not populated(token)
                for token in lines[index + 1].split()
            ):
                lines[index + 1] = line + " " + lines[index + 1]
                continue
        yield line


def _columns(row: re.Match[str]) -> tuple[str, str, str, str]:
    # The sanitized addresses shift the whole row. Use State as the anchor
    # for incomplete rows, keeping the token split for full or compact rows.
    values = row[3].split()
    if len(values) == 4:
        return values[0], values[1], values[2], values[3]
    if len(values) == 3 and (
        values[0][0].isdigit()
        or (
            not populated(values[0])
            and row[3].index(values[0]) + len(row["state"]) >= 20
        )
    ):
        return "", values[0], values[1], values[2]
    columns = ["", "", "", ""]
    for token in re.finditer(r"\S+", row[3]):
        offset = token.start() + len(row["state"])
        column = sum(offset >= boundary for boundary in (20, 31, 42))
        if columns[column] or (
            column == 0 and populated(token[0]) and not re.search(r"\d", token[0])
        ):
            raise ValueError(f"Invalid BFD row: {row[0]}")
        # Interface is 15 columns wide. A full-width name can touch Time.
        if column == 0 and re.fullmatch(r"[A-Za-z]\S{14}\d+\.\d+", token[0]):
            columns[0], columns[1] = token[0][:15], token[0][15:]
        else:
            columns[column] = token[0]
    return columns[0], columns[1], columns[2], columns[3]


def _session(peer: BfdPeer, row: re.Match[str]) -> BfdSessionEntry:
    name, detect, transmit, multiplier = _columns(row)
    entry = BfdSessionEntry()
    if populated(row[2]):
        entry["state"] = row[2]
    try:
        if populated(detect):
            entry["detect_time"] = float(detect)
        if populated(transmit):
            entry["transmit_interval"] = float(transmit)
        if populated(multiplier):
            entry["multiplier"] = int(multiplier)
    except ValueError as exc:
        raise ValueError(f"Invalid BFD row: {row[0]}") from exc
    if populated(name):
        interface = canonical_interface_name(name, os=OS.JUNIPER_JUNOS)
        insert(peer.setdefault("interfaces", {}), interface, entry, row[0])
    elif "without_interface" in peer:
        raise ValueError(f"Duplicate BFD session: {row[0]}")
    else:
        peer["without_interface"] = entry
    return entry


def _detail(entry: BfdSessionEntry, line: str) -> None:
    if row := _CLIENT.fullmatch(line):
        client = entry.setdefault("clients", {}).setdefault(row[1], {})
        intervals = ClientIntervals()
        store_fields(cast(dict[str, object], intervals), row, ClientIntervals)
        if row[2]:
            areas = client.setdefault("realms", {}).setdefault(row[2], {})
            insert(areas, row[3], intervals, line)
        elif "intervals" in client:
            raise ValueError(f"Duplicate BFD client: {line}")
        else:
            client["intervals"] = intervals
    elif line == "Remote is control-plane independent":
        insert(
            cast(dict[str, object], entry),
            "remote_control_plane_independent",
            True,
            line,
        )
    else:
        read_fields(cast(dict[str, object], entry), line, _DETAILS, BfdSessionEntry)


@register(
    OS.JUNIPER_JUNOS,
    r"show bfd session address (?P<address>[\dA-Fa-f.:]+) extensive",
    doc_template="show bfd session address <address> extensive",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show bfd session address (?P<address>[\dA-Fa-f.:]+) detail",
    doc_template="show bfd session address <address> detail",
)
@register(OS.JUNIPER_JUNOS, "show bfd session")
class ShowBfdSessionParser(
    BaseParser[ShowBfdSessionResult, "ShowBfdSessionResultWithNulls"]
):
    """Parse Junos 'show bfd session' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BFD})

    @classmethod
    def parse(cls, output: str) -> ShowBfdSessionResult:
        """Read summary, detail, and extensive rows with their common footer."""
        lines = junos_lines(
            output, r"show bfd session(?: address \S+ (?:detail|extensive))?"
        )
        sessions: dict[str, BfdPeer] = {}
        result = ShowBfdSessionResult(sessions=sessions)
        for pattern in (_RATES, _TOTALS):
            if lines and (match := pattern.fullmatch(lines[-1])):
                store_fields(
                    cast(dict[str, object], result), match, ShowBfdSessionResult
                )
                lines.pop()
        entry = None
        for line in _rows(lines):
            if " ".join(line.split()) in {
                "Detect Transmit",
                "Address State Interface Time Interval Multiplier",
            }:
                continue
            if row := _ROW.fullmatch(line):
                entry = _session(sessions.setdefault(row[1], {}), row)
            elif entry is not None:
                _detail(entry, line)
            else:
                raise ValueError(f"Invalid BFD row: {line}")
        if not sessions and result.get("total_sessions") != 0:
            raise ValueError(f"Missing BFD rows: {lines}")
        return result
