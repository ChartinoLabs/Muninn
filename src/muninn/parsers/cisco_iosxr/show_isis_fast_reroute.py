"""Parse IOS-XR show isis fast-reroute and show isis fast-reroute detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AddressFamily, IsisInstance, Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, fields, placeholder, without_prompt
from ._igp_lines import NUMBER
from ._mpls import binding_sid
from .show_isis_fast_reroute_summary import FrrLevel

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_fast_reroute import ResultWithNulls

SourceId = Annotated[str, SchemaDoc("Source IS-IS LSP identifier.")]


class Node(TypedDict):
    """Repair node on a TI-LFA backup."""

    name: str
    address: str
    label: NotRequired[int | str]


class NextHop(TypedDict):
    """Forwarding information shared by primary and backup paths."""

    next_hop: str
    interface: str
    neighbor: str
    label: NotRequired[int | str]
    srgb_base: NotRequired[int]
    weight: NotRequired[int]


class Backup(NextHop, total=False):
    """Repair path and protection properties from the FRR legend."""

    type: str
    metric: int
    p_node: Node
    q_node: Node
    prefix_label: int | str
    backup_source: str
    primary_path: bool
    total_metric: int
    line_card_disjoint: bool
    node_protecting: bool
    downstream: bool
    srlg_disjoint: bool


class Path(NextHop, total=False):
    """One next hop and its own backup."""

    has_frr_backup: bool
    backup: Backup


class PrefixSid(TypedDict, total=False):
    """Prefix-SID index, flags and algorithm."""

    index: int
    r_flag: int
    n_flag: int
    p_flag: int
    e_flag: int
    v_flag: int
    l_flag: int
    algorithm: int


class Source(TypedDict):
    """Originating LSP information."""

    address: str
    prefix_sid: NotRequired[PrefixSid]


class Advertisement(TypedDict, total=False):
    """Connected route advertisement."""

    level: str
    metric: int
    source: str


class Route(TypedDict, total=False):
    """IS-IS route or RIB backup for a directly connected prefix."""

    protocol: str
    connected_interface: str
    rib_backup: bool
    metric: int
    distance: int
    label: int | str
    priority: str
    installed: str
    uptime: str
    paths: list[Path]
    sources: dict[SourceId, Source]
    advertisement: Advertisement


class Topology(TypedDict):
    """FRR backups in one address family."""

    maximum_parallel_path_count: NotRequired[int]
    levels: dict[FrrLevel, dict[Prefix, Route]]


class Result(TypedDict):
    """FRR tables by instance and address family."""

    instances: dict[IsisInstance, dict[AddressFamily, Topology]]


_ROUTE = re.compile(
    rf"(\S+)\s+({IPV4_PREFIX}|RIB backup) \[{NUMBER}/{NUMBER}\]"
    r"(?: Label: ([^,]+), (.+) priority)?"
)
_HOP = re.compile(
    rf"via ({IPV4_ADDRESS}), ([^,\s]+),? (?:Label: ([^,]+), )?"
    r"([^,\s]+), SRGB Base: ([^,]+), Weight:\s*(.*)"
)
_FLAGS = re.compile(
    r"P: (?P<primary_path>[^,]+), TM: (?P<total_metric>[^,]+), "
    r"LC: (?P<line_card_disjoint>[^,]+), NP: (?P<node_protecting>[^,]+), "
    r"D: (?P<downstream>[^,]+), SRLG: (?P<srlg_disjoint>.+)"
)
_SID = (
    r"prefix-SID index (?P<n_index>[^,]+), "
    r"R:(?P<n_r_flag>\S+) N:(?P<n_n_flag>\S+) "
    r"P:(?P<n_p_flag>\S+) E:(?P<n_e_flag>\S+) "
    r"V:(?P<n_v_flag>\S+) L:(?P<n_l_flag>[^,]+), "
    r"Alg:(?P<n_algorithm>.+)",
)


def _number(value: str, line: str) -> int:
    if not value.isdecimal():
        raise ValueError(line)
    return int(value)


def _hop(text: str, line: str) -> NextHop:
    m = _HOP.fullmatch(text)
    if not m:
        raise ValueError(line)
    hop = NextHop(
        next_hop=m[1],
        interface=canonical_interface_name(m[2], os=OS.CISCO_IOSXR),
        neighbor=m[4],
    )
    if m[3] and not placeholder(m[3]):
        hop["label"] = binding_sid(m[3])
    if not placeholder(m[5]):
        hop["srgb_base"] = _number(m[5], line)
    if m[6] and not placeholder(m[6]):
        hop["weight"] = _number(m[6], line)
    return hop


def _flags(backup: Backup, line: str) -> None:
    m = _FLAGS.fullmatch(line)
    if not m:
        raise ValueError(line)
    for key, value in m.groupdict().items():
        if placeholder(value):
            continue
        check_new(backup, key, line)
        if key == "total_metric":
            backup["total_metric"] = _number(value, line)
        elif value in {"Yes", "No"}:
            backup.update({key: value == "Yes"})
        else:
            raise ValueError(line)


def _repair(backup: Backup, line: str) -> None:
    if m := re.fullmatch(
        rf"([PQ]) node: (\S+) \[({IPV4_ADDRESS})\], Label: (.+)", line
    ):
        node = Node(name=m[2], address=m[3])
        if not placeholder(m[4]):
            node["label"] = binding_sid(m[4])
        check_new(backup, m[1].lower() + "_node", line)
        if m[1] == "P":
            backup["p_node"] = node
        else:
            backup["q_node"] = node
    elif m := re.fullmatch(r"Prefix label: (.+)", line):
        if not placeholder(m[1]):
            check_new(backup, "prefix_label", line)
            backup["prefix_label"] = binding_sid(m[1])
    elif line.startswith("P:"):
        _flags(backup, line)
    elif not fields(backup, line, (r"Backup-src: (?P<backup_source>.+)",)):
        raise ValueError(line)


def _backup(route: Route, line: str) -> None:
    if not route.get("paths"):
        raise ValueError(line)
    path = route["paths"][-1]
    if line == "No FRR backup":
        check_new(path, "has_frr_backup", line)
        path["has_frr_backup"] = False
    elif m := re.fullmatch(r"Backup path: ([^,]+), (via .+), Metric: (.+)", line):
        check_new(path, "has_frr_backup", line)
        backup = Backup(**_hop(m[2], line), type=m[1])
        if not placeholder(m[3]):
            backup["metric"] = _number(m[3], line)
        path.update(has_frr_backup=True, backup=backup)
    elif "backup" in path:
        _repair(path["backup"], line)
    else:
        raise ValueError(line)


def _source(route: Route, line: str) -> None:
    if m := re.fullmatch(rf"src (\S+), ({IPV4_ADDRESS})", line):
        sources = route.setdefault("sources", {})
        check_new(sources, m[1], line)
        sources[m[1]] = Source(address=m[2])
    elif route.get("sources") and fields(sid := PrefixSid(), line, _SID):
        source = next(reversed(route["sources"].values()))
        check_new(source, "prefix_sid", line)
        source["prefix_sid"] = sid
    else:
        raise ValueError(line)


def _detail(route: Route, line: str) -> None:
    if line.startswith("via "):
        route.setdefault("paths", []).append(Path(**_hop(line, line)))
    elif line.startswith(
        (
            "Backup path:",
            "No FRR backup",
            "P node:",
            "Q node:",
            "Prefix label:",
            "Backup-src:",
            "P:",
        )
    ):
        _backup(route, line)
    elif line.startswith(("src ", "prefix-SID ")):
        _source(route, line)
    elif m := re.fullmatch(r"is directly connected, (\S+)", line):
        check_new(route, "connected_interface", line)
        route["connected_interface"] = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
    elif re.match(r"\S+ adv ", line):
        adv = Advertisement()
        if not fields(
            adv, line, (r"(?P<level>\S+) adv \[(?P<n_metric>.+)\] (?P<source>.+)",)
        ):
            raise ValueError(line)
        check_new(route, "advertisement", line)
        route["advertisement"] = adv
    elif line.startswith("Installed "):
        if not fields(
            route, line, (r"Installed (?P<installed>.+) for (?P<uptime>\S+)",)
        ):
            raise ValueError(line)
    elif not _information(line):
        raise ValueError(line)


def _information(line: str) -> bool:
    """Allow extra labels and status messages outside the FRR row grammar."""
    return bool(re.fullmatch(r"[A-Za-z][A-Za-z ]+(?:: [^,\[\]]+| is \S+)", line))


def _route(topology: Topology, lines: list[str]) -> None:
    header = lines[0]
    route = Route()
    if connected := re.fullmatch(rf"C\s+({IPV4_PREFIX})", header):
        # A connected prefix gets its level and metric from the RIB backup.
        backups = [row for row in lines if " RIB backup " in row]
        if len(backups) != 1:
            raise ValueError(f"Expected one RIB backup for {header}: {backups}")
        header = backups[0]
        lines.remove(header)
        route.update(protocol="C", rib_backup=True)
    m = _ROUTE.fullmatch(header)
    if not m or bool(connected) != (m[2] == "RIB backup"):
        raise ValueError(header)
    prefix = connected[1] if connected else m[2]
    routes = topology["levels"].setdefault(m[1], {})
    check_new(routes, prefix, header)
    routes[prefix] = route
    if not placeholder(m[3]):
        route["metric"] = _number(m[3], header)
    if not placeholder(m[4]):
        route["distance"] = _number(m[4], header)
    if m[5] and not placeholder(m[5]):
        route["label"] = binding_sid(m[5])
    if m[6] and not placeholder(m[6]):
        route["priority"] = m[6]
    for line in lines[1:]:
        _detail(route, line)


def _topology(lines: list[str]) -> Topology:
    topology = Topology(levels={})
    block: list[str] = []
    for line in lines:
        if not line or (not block and re.match(r"(?:Codes: )?\w+ - ", line)):
            continue  # FRR codes legend
        if fields(
            topology,
            line,
            (r"Maximum parallel path count: (?P<n_maximum_parallel_path_count>.+)",),
        ):
            continue
        if re.match(
            r"\S+\s+\d+\.\d+\.[\d.]+/|(?:C|L\d+)\s+(?!-|RIB backup|adv )\S", line
        ):
            if block:
                _route(topology, block)
            block = [line]
        elif block:
            block.append(line)
        elif not _information(line):
            raise ValueError(line)
    if not block:
        raise ValueError("Missing IS-IS FRR routes")
    _route(topology, block)
    return topology


@register(OS.CISCO_IOSXR, "show isis fast-reroute")
@register(OS.CISCO_IOSXR, "show isis fast-reroute detail")
class ShowIsisFastRerouteParser(BaseParser[Result, "ResultWithNulls"]):
    """Read primary and backup paths, including ECMP and TI-LFA repairs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse FRR tables without merging paths from different prefixes."""
        result = Result(instances={})
        output = re.sub(
            r"(?m)(\bvia [^\n,]+, [^,\s]+,?)\s*\n[ \t]+(?=\S+, SRGB Base: )",
            r"\1 ",
            without_prompt(output),
        )
        for block in re.split(r"(?m)(?=^[ \t]*IS-IS \S+ .+ FRR backups)", output)[1:]:
            header, *lines = map(str.strip, block.splitlines())
            m = re.fullmatch(r"IS-IS (\S+) (.+) FRR backups", header)
            if not m:
                raise ValueError(header)
            families = result["instances"].setdefault(m[1], {})
            check_new(families, m[2], header)
            families[m[2]] = _topology(lines)
        if not result["instances"]:
            raise ValueError("Missing IS-IS FRR backups")
        return result
