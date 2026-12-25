"""Parse IOS-XE IPv4 CEF internal forwarding entries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cef import (
    ADJACENCY,
    LOOKUP,
    REPAIR,
    Adjacency,
    CefLines,
    CefTable,
    Dependents,
    InterfaceSource,
    LabelType,
    LocalLabel,
    RepairPath,
    adjacency,
    dependents,
    flags,
    interface,
    interface_source,
    local_labels,
    repair,
    table_counts,
    table_epoch,
)
from ._mpls import NUMBER, has_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_cef_internal import ShowIpCefInternalResultWithNulls


PathListId = Annotated[str, SchemaDoc("CEF path list pointer.")]
PathId = Annotated[str, SchemaDoc("Path pointer within a CEF path list.")]
ChainType = Annotated[
    str, SchemaDoc("Label chain type, such as disposition or label switch.")
]
ChainName = Annotated[str, SchemaDoc("GSB chain name.")]
ChainRole = Annotated[str, SchemaDoc("Forwarding role, such as primary or repair.")]


class Step(TypedDict):
    """A label or adjacency in forwarding order."""

    label: NotRequired[str]
    adjacency: NotRequired[Adjacency]


class Chain(TypedDict):
    """Output or label chain and fast reroute branches."""

    pointer: NotRequired[str]
    steps: NotRequired[list[Step]]
    frr: NotRequired[str]
    frr_pointer: NotRequired[str]
    branches: NotRequired[dict[ChainRole, list[Step]]]
    action: NotRequired[str]
    lookup_tables: NotRequired[dict[AddressFamily, str]]


class FeatureSpace(TypedDict):
    """CEF feature data and label forwarding chains."""

    iprm: NotRequired[str]
    broker: NotRequired[str]
    distribution_priority: NotRequired[str]
    lfd_prefix: NotRequired[str]
    local_label_count: NotRequired[int]
    local_labels: NotRequired[dict[LabelType, LocalLabel]]
    contains_path_extension_list: NotRequired[bool]
    chains: NotRequired[dict[LabelType, dict[ChainType, Chain]]]


class GsbChain(TypedDict):
    """Connected chain index and pointer."""

    index: int
    pointer: str


class LoadInfo(TypedDict):
    """Load sharing on the non-EOS chain."""

    pointer: str
    sharing: str
    flags: str
    locks: int


class Subblocks(TypedDict):
    """Source and dependency information for one prefix."""

    rr_sources: NotRequired[int]
    rr_flags: NotRequired[list[str]]
    non_eos_chain_loadinfo: NotRequired[LoadInfo]
    special_source: NotRequired[str]
    gsb: NotRequired[dict[ChainName, GsbChain]]
    interface_source: NotRequired[InterfaceSource]
    covered_dependent_prefixes: NotRequired[Dependents]


class InterfaceNumber(TypedDict):
    """CEF interface number and optional adjacency address."""

    if_number: int
    address: NotRequired[str]


class Extensions(TypedDict):
    """MPLS short path extensions."""

    flags: NotRequired[list[str]]
    moi_flags: str
    label: NotRequired[str]


class Recursion(TypedDict):
    """Recursive resolution via a binding SID."""

    via: str
    table: str
    label: str
    fib: str
    terminal_fibs: int
    bslbl: str
    path_list_id: NotRequired[str]


class Path(TypedDict):
    """One path, with any forwarding and repair details."""

    share: str
    type: str
    flags: NotRequired[list[str]]
    mpls_short_path_extensions: NotRequired[Extensions]
    next_hop: NotRequired[str]
    interface: NotRequired[str]
    label: NotRequired[str]
    repair: NotRequired[bool]
    repair_path: NotRequired[RepairPath]
    adjacency: NotRequired[Adjacency]
    recursive: NotRequired[Recursion]
    action: NotRequired[str]
    glean: NotRequired[bool]


class PathList(TypedDict):
    """CEF path list with paths grouped by address family."""

    locks: int
    sharing: str
    flags_hex: str
    flags: list[str]
    address_families: dict[AddressFamily, dict[PathId, Path]]


class InternalPrefix(TypedDict):
    """IPv4 internal forwarding entry."""

    epoch: int
    flags: NotRequired[list[str]]
    intf_rcv: NotRequired[bool]
    rib: NotRequired[str]
    reference_count: int
    sharing: str
    sources: NotRequired[list[str]]
    feature_space: NotRequired[FeatureSpace]
    subblocks: NotRequired[Subblocks]
    ifnums: NotRequired[dict[InterfaceName, InterfaceNumber]]
    path_lists: NotRequired[dict[PathListId, PathList]]
    output_chain: NotRequired[Chain]


class InternalTable(TypedDict):
    """VRF forwarding database and internal prefixes."""

    summary: CefTable
    prefixes: dict[Prefix, InternalPrefix]


class ShowIpCefInternalResult(TypedDict):
    """Single-prefix lookup or VRF tables."""

    status: NotRequired[str]
    vrfs: NotRequired[dict[VrfName, InternalTable]]
    prefixes: NotRequired[dict[Prefix, InternalPrefix]]


_HEADER = (
    rf"({IPV4_PREFIX}), epoch (\d+)(?:, flags \[([^\]]+)\])?"
    r"(, intf-rcv)?(?:, RIB\[([^\]]+)\])?, refcnt (\d+), (\S+) sharing"
)
_LIST = r"path list (\S+), (\d+) locks, ([^,]+), flags (\S+) \[(.+)\]"
_PATH = r"path (\S+), share (\d+/\d+), type ([^,]+), for ([^,]+)(?:, flags \[(.+)\])?"


def _step(line: str) -> Step:
    if row := re.fullmatch(r"label (\S+)", line):
        return {"label": row[1]}
    if row := re.fullmatch(ADJACENCY, line):
        return {"adjacency": adjacency(row)}
    raise ValueError(f"Invalid CEF chain step: {line}")


def _branch(lines: Lines, first: str) -> list[Step]:
    steps: list[Step] = []
    line = first
    while True:
        step = _step(line.removesuffix(">"))
        if "label" not in step or has_value(step["label"]):
            steps.append(step)
        if line.endswith(">"):
            return steps
        line = lines.expect(r".+")[0]


def _chain(lines: Lines) -> Chain:
    chain: Chain = {}
    if row := lines.take(r"Lookup in table ([^:]+):(\S+)"):
        return {"lookup_tables": {row[1]: row[2]}}
    if action := lines.take(r"no route|[A-Za-z][\w-]*"):
        return {"action": action[0]}
    while row := lines.take(r"label \S+|" + ADJACENCY):
        if not row[0].startswith("label ") or has_value(row[0][6:]):
            chain.setdefault("steps", []).append(_step(row[0]))
    if frr := lines.take(r"FRR (\S+)(?: \((\S+)\))?"):
        chain["frr"] = frr[1]
        if frr[2]:
            chain["frr_pointer"] = frr[2]
        while row := lines.take(r"<([^:]+):\s+(.+)"):
            branches = chain.setdefault("branches", {})
            if row[1] in branches:
                raise ValueError(f"Duplicate FRR role: {row[0]}")
            branches[row[1]] = _branch(lines, row[2])
    if not chain:
        raise ValueError(f"Expected forwarding chain at {lines.next_line}")
    return chain


def _features(lines: Lines) -> FeatureSpace:
    features: FeatureSpace = {}
    if iprm := lines.value(r"IPRM: (\S+)"):
        features["iprm"] = iprm
    if broker := lines.take(r"Broker: (.+), distributed at (\S+) priority"):
        features["broker"] = broker[1]
        features["distribution_priority"] = broker[2]
    if lfd := lines.take(rf"LFD: ({IPV4_PREFIX}) {NUMBER} local labels?"):
        features["lfd_prefix"] = lfd[1]
        if lfd[2]:
            features["local_label_count"] = int(lfd[2])
    if labels := local_labels(lines):
        features["local_labels"] = labels
    if lines.take("contains path extension list"):
        features["contains_path_extension_list"] = True
    while row := lines.take(r"(\S+) (.+) chain (0x[\da-fA-F]+)"):
        chains = features.setdefault("chains", {}).setdefault(row[1], {})
        if row[2] in chains:
            raise ValueError(f"Duplicate label chain: {row[0]}")
        chain = _chain(lines)
        chain["pointer"] = row[3]
        chains[row[2]] = chain
    return features


def _subblocks(lines: Lines) -> Subblocks:
    blocks: Subblocks = {}
    if rr := lines.take(r"(\d+) RR source \[(.+)\]"):
        blocks["rr_sources"] = int(rr[1])
        blocks["rr_flags"] = flags(rr[2])
    if load := lines.take(
        r"non-eos chain loadinfo (\S+), ([^,]+), flags (\S+), (\d+) locks"
    ):
        blocks["non_eos_chain_loadinfo"] = {
            "pointer": load[1],
            "sharing": load[2],
            "flags": load[3],
            "locks": int(load[4]),
        }
    if special := lines.value(r"Special source: (.+)"):
        blocks["special_source"] = special
    while row := lines.take(r"gsb (.+)\((\d+)\): (\S+)"):
        chains = blocks.setdefault("gsb", {})
        if row[1] in chains:
            raise ValueError(f"Duplicate GSB chain: {row[0]}")
        chains[row[1]] = {"index": int(row[2]), "pointer": row[3]}
    if source := interface_source(lines):
        blocks["interface_source"] = source
    if counts := dependents(lines):
        blocks["covered_dependent_prefixes"] = counts
    return blocks


def _ifnums(lines: Lines) -> dict[str, InterfaceNumber]:
    interfaces: dict[str, InterfaceNumber] = {}
    while row := lines.take(rf"({INTERFACE_NAME})\((\d+)\)(?:: ({IPV4_ADDRESS}))?"):
        name = interface(row[1])
        if name in interfaces:
            raise ValueError(f"Duplicate CEF interface: {row[0]}")
        entry: InterfaceNumber = {"if_number": int(row[2])}
        if row[3]:
            entry["address"] = row[3]
        interfaces[name] = entry
    return interfaces


def _extensions(row: re.Match[str]) -> Extensions:
    extensions: Extensions = {"moi_flags": row[2]}
    if has_value(row[1]):
        extensions["flags"] = [item.strip() for item in row[1].split("|")]
    if has_value(row[3]):
        extensions["label"] = row[3]
    return extensions


def _forwarding(lines: Lines, path: Path) -> None:
    if row := lines.take(
        rf"nexthop ({IPV4_ADDRESS}) ({INTERFACE_NAME})"
        r"(?: label ([^, ]+))?(, repair)?, (.+)"
    ):
        path["next_hop"] = row[1]
        path["interface"] = interface(row[2])
        if has_value(row[3]):
            path["label"] = row[3]
        if row[4]:
            path["repair"] = True
        path["adjacency"] = _path_adjacency(row[5], row[0])
        if alt := lines.take(REPAIR):
            path["repair_path"] = repair(alt)
    elif row := lines.take(
        r"recursive via (\S+)\[([^\]]+)\] label (\S+), fib (\S+), "
        r"(\d+) terminal fib, bslbl:(\S+)"
    ):
        path["recursive"] = {
            "via": row[1],
            "table": row[2],
            "label": row[3],
            "fib": row[4],
            "terminal_fibs": int(row[5]),
            "bslbl": row[6],
        }
    elif row := lines.take(rf"(\S+) (?:for|to) ({INTERFACE_NAME})(?:, (.+))?"):
        path["action"] = row[1]
        path["interface"] = interface(row[2])
        if row[3] == "glean":
            path["glean"] = True
        elif row[3]:
            path["adjacency"] = _path_adjacency(row[3], row[0])
    elif action := lines.take(r"no route|[A-Za-z][\w-]*"):
        path["action"] = action[0]


def _path_adjacency(value: str, line: str) -> Adjacency:
    if adj := re.fullmatch(ADJACENCY, value):
        return adjacency(adj)
    raise ValueError(f"Invalid path adjacency: {line}")


def _paths(lines: Lines, row: re.Match[str]) -> PathList:
    result: PathList = {
        "locks": int(row[2]),
        "sharing": row[3],
        "flags_hex": row[4],
        "flags": flags(row[5]),
        "address_families": {},
    }
    while head := lines.take(_PATH):
        paths = result["address_families"].setdefault(head[4], {})
        if head[1] in paths:
            raise ValueError(f"Duplicate path: {head[0]}")
        path: Path = {"share": head[2], "type": head[3]}
        if head[5]:
            path["flags"] = flags(head[5])
        if ext := lines.take(
            r"MPLS short path extensions: \[(.+)\] MOI flags = (\S+) label (\S+)"
        ):
            path["mpls_short_path_extensions"] = _extensions(ext)
        _forwarding(lines, path)
        # A recursive path introduces its resolving list on the following row.
        if "recursive" in path and (child := re.fullmatch(_LIST, lines.next_line)):
            path["recursive"]["path_list_id"] = child[1]
        paths[head[1]] = path
    if not result["address_families"]:
        raise ValueError(f"Missing CEF path: {lines.next_line}")
    return result


def _attributes(row: re.Match[str], entry: InternalPrefix) -> None:
    if row[3]:
        entry["flags"] = flags(row[3])
    if row[4]:
        entry["intf_rcv"] = True
    if row[5]:
        entry["rib"] = row[5]


def _prefix(lines: Lines, row: re.Match[str]) -> InternalPrefix:
    entry: InternalPrefix = {
        "epoch": int(row[2]),
        "reference_count": int(row[6]),
        "sharing": row[7],
    }
    if sources := lines.value(r"sources: (.+)"):
        entry["sources"] = flags(sources)
    _attributes(row, entry)
    if lines.take("feature space:"):
        entry["feature_space"] = _features(lines)
    if lines.take("subblocks:"):
        entry["subblocks"] = _subblocks(lines)
    if nums := lines.take(r"ifnums:( \(none\))?"):
        entry["ifnums"] = {} if nums[1] else _ifnums(lines)
    while head := lines.take(_LIST):
        lists = entry.setdefault("path_lists", {})
        if head[1] in lists:
            raise ValueError(f"Duplicate path list: {head[0]}")
        lists[head[1]] = _paths(lines, head)
    if lines.take("output chain:"):
        entry["output_chain"] = _chain(lines)
    return entry


def _prefixes(lines: Lines) -> dict[str, InternalPrefix]:
    prefixes: dict[str, InternalPrefix] = {}
    while row := lines.take(_HEADER):
        if row[1] in prefixes:
            raise ValueError(f"Duplicate CEF prefix: {row[0]}")
        prefixes[row[1]] = _prefix(lines, row)
    if not prefixes:
        raise ValueError(f"Expected internal CEF prefix: {lines.next_line}")
    return prefixes


@register(
    OS.CISCO_IOSXE,
    rf"show ip cef vrf (?P<vrf>[^\s|]+) (?P<ip>{LOOKUP}) internal",
    doc_template="show ip cef vrf <vrf> <ip> internal",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip cef (?P<ip>{LOOKUP}) internal",
    doc_template="show ip cef <ip> internal",
)
@register(OS.CISCO_IOSXE, "show ip cef internal")
class ShowIpCefInternalParser(
    BaseParser[ShowIpCefInternalResult, "ShowIpCefInternalResultWithNulls"]
):
    """Parse IOS-XE IPv4 CEF internal forwarding entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpCefInternalResult:
        """Keep explicit VRF tables separate from unscoped prefix lookups."""
        lines = CefLines(output)
        if status := lines.value(r"IPv4 CEF is (.+)"):
            vrfs: dict[str, InternalTable] = {}
            while lines.rows:
                name = lines.expect(r"VRF (\S+)")[1]
                if name in vrfs:
                    raise ValueError(f"Duplicate VRF: {name}")
                table: CefTable = {}
                table_counts(lines, table)
                table_epoch(lines, table)
                vrfs[name] = {"summary": table, "prefixes": _prefixes(lines)}
            if not vrfs:
                raise ValueError("Missing CEF table")
            return {"status": status, "vrfs": vrfs}
        prefixes = _prefixes(lines)
        lines.finish()
        return {"prefixes": prefixes}
