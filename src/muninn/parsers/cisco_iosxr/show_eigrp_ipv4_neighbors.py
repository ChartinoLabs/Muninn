"""Parse IOS-XR show eigrp [<process>] ipv4 [vrf <vrf>] neighbors [<detail>]."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, SchemaDoc, VrfNameOrDefault
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import aligned_cells, check_new
from ._igp_lines import NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_eigrp_ipv4_neighbors import ResultWithNulls

ProcessName = Annotated[
    str,
    SchemaDoc("EIGRP process name from the VR field or `null` for an unnamed process."),
]
AutonomousSystem = Annotated[
    str, SchemaDoc("EIGRP autonomous system number or legacy process number.")
]


class Neighbor(TypedDict, total=False):
    """Neighbor timers and optional detail."""

    handle: int
    hold_seconds: int
    uptime: Required[str]
    srtt_ms: int
    rto: int
    queue_count: int
    sequence: int
    bfd: str
    version: str
    retransmissions: int
    retries: int
    prefixes: int


class Result(TypedDict):
    """VRF, virtual router, AS, neighbor address and interface."""

    vrfs: dict[
        VrfNameOrDefault,
        dict[
            ProcessName,
            dict[
                AutonomousSystem, dict[NeighborAddress, dict[LocalInterface, Neighbor]]
            ],
        ],
    ]


_CURRENT = "H Address Interface Hold Uptime SRTT RTO Q Seq"
_LEGACY = "Address Interface Holdtime Uptime Q Seq SRTT RTO"
_HEADER = re.compile(r"IPv4-EIGRP (?:VR\((.+)\) )?Neighbors for AS\(([^)]+)\) VRF (.+)")
_PROCESS = re.compile(r"IP-EIGRP Neighbors for process (\S+)")
# A damaged address or handle can still leave an interface and timers.
_ROW = re.compile(
    rf"(?:{NUMBER}\s+)?{IPV4_ADDRESS}\b"
    rf"|(?:\S+\s+){{1,2}}[A-Za-z-]+\d\S*\s+{NUMBER}\s+\S+\s+{NUMBER}"
)
_DETAIL = re.compile(r"BFD [^:]+$|Version .*, (?:Retrans|Retries|Prefixes):")
_VERSION = re.compile(
    rf"Version (\S+|not advertised), Retrans: {NUMBER}, Retries: {NUMBER}"
    rf"(?:, Prefixes: {NUMBER})?"
)


def _detail(line: str, neighbor: Neighbor | None) -> None:
    if neighbor is None:
        raise ValueError(line)
    if line.startswith("BFD "):
        check_new(neighbor, "bfd", line)
        neighbor["bfd"] = line[4:]
    elif m := _VERSION.fullmatch(line):
        if neighbor.keys() & {"version", "retransmissions", "retries", "prefixes"}:
            raise ValueError(line)
        if m[1] != "not advertised":
            neighbor["version"] = m[1]
        if m[2].isdecimal():
            neighbor["retransmissions"] = int(m[2])
        if m[3].isdecimal():
            neighbor["retries"] = int(m[3])
        if m[4] and m[4].isdecimal():
            neighbor["prefixes"] = int(m[4])
    else:
        raise ValueError(line)


def _cells(line: str, columns: str, starts: list[int]) -> dict[str, str]:
    """Use header positions for blank cells, preserving wide values on full rows."""
    labels = columns.split()
    values = re.findall(r"(?i)\bnot set\b|\S+", line)
    if len(values) < len(labels) and starts:
        cells = aligned_cells(line, *starts)
        if [cell for cell in cells if cell] != values:
            raise ValueError(line)
        values = cells
    if len(values) != len(labels):
        raise ValueError(line)
    row = dict(zip(labels, values, strict=True))
    if not IPV4_ADDRESS_RE.fullmatch(row["Address"]) or not row["Uptime"]:
        raise ValueError(line)
    if not re.search(r"[A-Za-z].*\d", row["Interface"]):
        raise ValueError(line)
    for key, value in row.items():
        if (
            key not in ("Address", "Interface", "Uptime")
            and value
            and not re.fullmatch(NUMBER, value)
        ):
            raise ValueError(line)
    return row


def _row(
    line: str,
    columns: str,
    starts: list[int],
    neighbors: dict[str, dict[str, Neighbor]],
) -> Neighbor:
    row = _cells(line, columns, starts)
    neighbor = Neighbor(
        uptime=row["Uptime"],
        **numbers(
            handle=row.get("H"),
            hold_seconds=row["Hold" if columns == _CURRENT else "Holdtime"],
            srtt_ms=row["SRTT"],
            rto=row["RTO"],
            queue_count=row["Q"],
            sequence=row["Seq"],
        ),
    )
    links = neighbors.setdefault(row["Address"], {})
    name = canonical_interface_name(row["Interface"], os=OS.CISCO_IOSXR)
    check_new(links, name, line)
    links[name] = neighbor
    return neighbor


def _continuation(lines: Lines, row: str) -> str:
    """Find the indented timers after a wrapped interface, before the next peer."""
    while lines.line and not (
        _heading(lines.line) or _ROW.match(lines.line) or _DETAIL.match(lines.line)
    ):
        if lines.indent and (
            timers := lines.take(rf"{NUMBER}\s+\S+(?:\s+{NUMBER}){{4}}")
        ):
            return row + " " + timers[0]
        lines.require(r".+")
    raise ValueError(row)


def _read_table(
    lines: Lines, columns: str, neighbors: dict[str, dict[str, Neighbor]]
) -> None:
    neighbor = None
    starts: list[int] = []
    while lines.line and not _heading(lines.line):
        indent = lines.indent
        line = lines.require(r".+")[0]
        if re.match(r"(?:H\s+)?Address\s+Interface\s+Hold", line):
            if " ".join(line.split()) != columns:
                raise ValueError(line)
            starts = [indent + m.start() for m in re.finditer(r"\S+", line)][1:]
            neighbor = None
        elif _DETAIL.match(line):
            _detail(line, neighbor)
        elif _ROW.match(line):
            if len(line.split()) == columns.split().index("Interface") + 1:
                line = _continuation(lines, line)
            neighbor = _row(" " * indent + line, columns, starts, neighbors)


def _heading(line: str) -> tuple[str, str, str, str] | None:
    if m := _HEADER.fullmatch(line):
        return m[3], m[1] or "null", m[2], _CURRENT
    if m := _PROCESS.fullmatch(line):
        return "default", "null", m[1], _LEGACY
    if re.match(
        r"(?:IPv4|IP)-EIGRP (?:VR\(.+\) )?Neighbors for (?:AS\(|process\b)", line
    ):
        raise ValueError(line)
    return None


@register(OS.CISCO_IOSXR, "show eigrp neighbors")
@register(
    OS.CISCO_IOSXR,
    (
        r"show eigrp(?: (?P<process>\S+))? ipv4(?: vrf (?P<vrf>\S+))? "
        r"neighbors(?: (?P<detail>detail))?"
    ),
    doc_template="show eigrp [<process>] ipv4 [vrf <vrf>] neighbors [<detail>]",
)
class ShowEigrpIpv4NeighborsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show eigrp [<process>] ipv4 [vrf <vrf>] neighbors [<detail>]."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.EIGRP}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(vrfs={})
        lines = Lines(output)
        while lines.line:
            line = lines.require(r".+")[0]
            if heading := _heading(line):
                vrf, process, asn, columns = heading
                neighbors = (
                    result["vrfs"]
                    .setdefault(vrf, {})
                    .setdefault(process, {})
                    .setdefault(asn, {})
                )
                _read_table(lines, columns, neighbors)
        if not result["vrfs"]:
            raise ValueError("Missing EIGRP neighbors header")
        return result
