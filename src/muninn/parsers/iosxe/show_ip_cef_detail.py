"""Parse IOS and IOS-XE IPv4 CEF detail."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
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
from ._mpls import has_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_cef_detail import ShowIpCefDetailResultWithNulls


class NetFlow(TypedDict):
    """NetFlow autonomous systems and mask."""

    origin_as: str
    peer_as: str
    mask_bits: int


class NextHop(TypedDict):
    """One forwarding next hop with an optional repair."""

    next_hop: str
    interface: NotRequired[str]
    label: NotRequired[str]
    repair_path: NotRequired[RepairPath]


class LispSource(TypedDict):
    """LISP remote EID ownership, counters, and forwarding action."""

    sc: list[str]
    locator_status_bits: str
    locator_encap_iid: NotRequired[str]
    packets: int
    bytes: int
    forwarding_action: str
    encap_iid: NotRequired[str]
    configured_as: NotRequired[str]
    source_paths: NotRequired[list[NextHop]]


class LegacyPath(TypedDict):
    """Classic IOS via and next hop lines."""

    via: str
    interface: NotRequired[str]
    dependencies: int
    recursive: NotRequired[bool]
    next_hop: NotRequired[str]
    next_interface: NotRequired[str]
    next_via: NotRequired[str]
    adjacency: NotRequired[str]


class CefDetail(TypedDict):
    """IPv4 forwarding entry, sources, and resolution."""

    epoch: int
    flags: NotRequired[list[str]]
    sharing: NotRequired[str]
    version: NotRequired[int]
    cached_adjacency: NotRequired[str]
    packets: NotRequired[int]
    bytes: NotRequired[int]
    flow_as: NotRequired[str]
    flow_mask: NotRequired[int]
    paths: NotRequired[list[LegacyPath]]
    netflow: NotRequired[NetFlow]
    local_labels: NotRequired[dict[LabelType, LocalLabel]]
    lisp_remote_eid: NotRequired[LispSource]
    interest_list: NotRequired[list[str]]
    special_source: NotRequired[str]
    defnet_source: NotRequired[str]
    interface_source: NotRequired[InterfaceSource]
    bfd_state: NotRequired[str]
    bfd_tracking: NotRequired[str]
    bfd_interface: NotRequired[str]
    adjacency_source: NotRequired[Adjacency]
    covered_dependent_prefixes: NotRequired[Dependents]
    ipl_sources: NotRequired[int]
    ipl_flags: NotRequired[list[str]]
    dependent_covered_prefix_type: NotRequired[str]
    cover: NotRequired[str]
    recursive_via: NotRequired[str]
    next_hops: NotRequired[list[NextHop]]
    action: NotRequired[str]
    interface: NotRequired[str]


class NonStopForwarding(TypedDict):
    """Switchover and convergence counters."""

    routes_at_switchover: int
    switchover: str
    routes_after_convergence_and_purge: int
    purged: int


class DetailTable(TypedDict):
    """One VRF's summary and detailed entries."""

    summary: CefTable
    default_network: NotRequired[str]
    non_stop_forwarding: NotRequired[NonStopForwarding]
    prefixes: dict[Prefix, CefDetail]


class Switching(TypedDict):
    """Classic IOS CEF switching statistics."""

    table_version: int
    flags: str
    routes: int
    reresolve: int
    unresolved: int
    old: int
    new: int
    peak: int
    instant_recursive_resolutions: int
    used_background_process: int
    leaves: int
    nodes: int
    bytes: int
    inserts: int
    invalidations: int
    load_sharing_elements: int
    load_sharing_bytes: int
    load_sharing_references: int
    load_sharing_algorithm: str
    load_sharing_id: str
    cef_resets: int
    cef_resets_parenthetical: int
    revisions_of_existing_leaves: int
    resolution_timer: str
    current_seconds: int
    peak_seconds: int
    in_place_modifications: int
    aborted_modifications: int
    leaf_refcount: int
    node_refcount: int
    epoch: int
    epoch_entries: int
    adjacencies: int


class ShowIpCefDetailResult(TypedDict):
    """Prefix lookup or complete IOS forwarding tables."""

    status: NotRequired[str]
    vrfs: NotRequired[dict[VrfName, DetailTable]]
    switching: NotRequired[Switching]
    prefixes: NotRequired[dict[Prefix, CefDetail]]


def _switching(lines: Lines) -> Switching:
    header = lines.expect(r"IP CEF with switching \(Table Version (\d+)\), flags=(\S+)")
    routes = lines.expect(
        r"(\d+) routes, (\d+) reresolve, (\d+) unresolved "
        r"\((\d+) old, (\d+) new\), peak (\d+)"
    )
    resolutions = lines.expect(
        r"(\d+) instant recursive resolutions, (\d+) used background process"
    )
    tree = lines.expect(
        r"(\d+) leaves, (\d+) nodes, (\d+) bytes, (\d+) inserts, (\d+) invalidations"
    )
    sharing = lines.expect(
        r"(\d+) load sharing elements, (\d+) bytes, (\d+) references"
    )
    algorithm = lines.expect(r"(.+) load sharing algorithm, id (\S+)")
    resets = lines.expect(
        r"(\d+)\((\d+)\) CEF resets, (\d+) revisions of existing leaves"
    )
    timer = lines.expect(r"Resolution Timer: (.+) \(currently (\d+)s, peak (\d+)s\)")
    mods = lines.expect(r"(\d+) in-place/(\d+) aborted modifications")
    refs = lines.expect(r"refcounts:\s+(\d+) leaf, (\d+) node")
    epoch = lines.expect(r"Table epoch: (\d+) \((\d+) entries at this epoch\)")
    adj = lines.expect(r"Adjacency Table has (\d+) adjacencies")
    return {
        "table_version": int(header[1]),
        "flags": header[2],
        "routes": int(routes[1]),
        "reresolve": int(routes[2]),
        "unresolved": int(routes[3]),
        "old": int(routes[4]),
        "new": int(routes[5]),
        "peak": int(routes[6]),
        "instant_recursive_resolutions": int(resolutions[1]),
        "used_background_process": int(resolutions[2]),
        "leaves": int(tree[1]),
        "nodes": int(tree[2]),
        "bytes": int(tree[3]),
        "inserts": int(tree[4]),
        "invalidations": int(tree[5]),
        "load_sharing_elements": int(sharing[1]),
        "load_sharing_bytes": int(sharing[2]),
        "load_sharing_references": int(sharing[3]),
        "load_sharing_algorithm": algorithm[1],
        "load_sharing_id": algorithm[2],
        "cef_resets": int(resets[1]),
        "cef_resets_parenthetical": int(resets[2]),
        "revisions_of_existing_leaves": int(resets[3]),
        "resolution_timer": timer[1],
        "current_seconds": int(timer[2]),
        "peak_seconds": int(timer[3]),
        "in_place_modifications": int(mods[1]),
        "aborted_modifications": int(mods[2]),
        "leaf_refcount": int(refs[1]),
        "node_refcount": int(refs[2]),
        "epoch": int(epoch[1]),
        "epoch_entries": int(epoch[2]),
        "adjacencies": int(adj[1]),
    }


def _legacy(lines: Lines, entry: CefDetail, attributes: str) -> None:
    for value in attributes.split(", ") if attributes else []:
        if value.startswith("cached adjacency "):
            if "cached_adjacency" in entry:
                raise ValueError(f"Duplicate cached adjacency: {attributes}")
            entry["cached_adjacency"] = value.removeprefix("cached adjacency ")
        else:
            entry.setdefault("flags", []).append(value)
    if traffic := lines.take(r"(\d+) packets, (\d+) bytes"):
        entry["packets"], entry["bytes"] = map(int, traffic.groups())
    if flow := lines.take(r"Flow: AS (\S+), mask (\d+)"):
        if has_value(flow[1]):
            entry["flow_as"] = flow[1]
        entry["flow_mask"] = int(flow[2])
    _legacy_paths(lines, entry)


def _legacy_paths(lines: Lines, entry: CefDetail) -> None:
    while via := lines.take(
        rf"via ({IPV4_ADDRESS}|{INTERFACE_NAME})(?:, ({INTERFACE_NAME}))?"
        r", (\d+) dependencies(, recursive)?"
    ):
        path: LegacyPath = {
            "via": interface(via[1]) if INTERFACE_NAME_RE.fullmatch(via[1]) else via[1],
            "dependencies": int(via[3]),
        }
        if via[2]:
            path["interface"] = interface(via[2])
        if via[4]:
            path["recursive"] = True
        if hop := lines.take(
            rf"next hop ({IPV4_ADDRESS})(?:, ({INTERFACE_NAME}))?"
            rf"(?: via ({IPV4_PREFIX}))?"
        ):
            path["next_hop"] = hop[1]
            if hop[2]:
                path["next_interface"] = interface(hop[2])
            if hop[3]:
                path["next_via"] = hop[3]
        if adj := lines.value(r"(.+) adjacency"):
            path["adjacency"] = adj
        paths = entry.setdefault("paths", [])
        if path in paths:
            raise ValueError(f"Duplicate path: {via[0]}")
        paths.append(path)


def _next_hops(lines: Lines) -> list[NextHop]:
    hops: list[NextHop] = []
    while row := lines.take(
        rf"nexthop ({IPV4_ADDRESS})(?: ({INTERFACE_NAME}))?(?: label (\S+))?"
    ):
        hop: NextHop = {"next_hop": row[1]}
        if row[2]:
            hop["interface"] = interface(row[2])
        if row[3] and has_value(row[3]):
            hop["label"] = row[3]
        if alt := lines.take(REPAIR):
            hop["repair_path"] = repair(alt)
        if hop in hops:
            raise ValueError(f"Duplicate CEF next hop: {row[0]}")
        hops.append(hop)
    return hops


def _lisp(lines: CefLines, sc: re.Match[str]) -> LispSource:
    row = lines.expect(
        r"LISP remote EID: (\d+) packets (\d+) bytes fwd action ([^,]+)"
        r"(?:, cfg as (.+)|, encap_iid (\S+))?"
    )
    source: LispSource = {
        "sc": flags(sc[1]),
        "locator_status_bits": sc[2],
        "packets": int(row[1]),
        "bytes": int(row[2]),
        "forwarding_action": row[3],
    }
    if sc[3]:
        source["locator_encap_iid"] = sc[3]
    if row[4]:
        source["configured_as"] = row[4]
    if row[5]:
        source["encap_iid"] = row[5]
    if block := lines.take_block("LISP source path list"):
        source["source_paths"] = _next_hops(block)
        block.finish()
    return source


def _sources(lines: CefLines, entry: CefDetail) -> None:
    if flow := lines.take(r"NetFlow: Origin AS (\S+), Peer AS (\S+), Mask Bits (\d+)"):
        entry["netflow"] = {
            "origin_as": flow[1],
            "peer_as": flow[2],
            "mask_bits": int(flow[3]),
        }
    if labels := local_labels(lines):
        entry["local_labels"] = labels
    if sc := lines.take(
        r"SC (.+): LISP remote EID - locator status bits ([^,]+)(?:, encap_iid (\S+))?"
    ):
        entry["lisp_remote_eid"] = _lisp(lines, sc)
    if lines.take("Interest List:"):
        entry["interest_list"] = []
        while item := lines.take(r"- (.+)"):
            entry["interest_list"].append(item[1])
    if bfd := lines.take(
        rf"BFD state (.+), tracking (.+) BFD session on ({INTERFACE_NAME})"
    ):
        entry["bfd_state"] = bfd[1]
        entry["bfd_tracking"] = bfd[2]
        entry["bfd_interface"] = interface(bfd[3])
    if source := lines.value(r"Special source: (.+)"):
        entry["special_source"] = source
    if network := lines.value(rf"DefNet source: ({IPV4_PREFIX})"):
        entry["defnet_source"] = network
    if adj := lines.take("Adj source: " + ADJACENCY):
        entry["adjacency_source"] = adjacency(adj)


def _dependencies(lines: Lines, entry: CefDetail) -> None:
    if covered := dependents(lines):
        entry["covered_dependent_prefixes"] = covered
    # IOS releases vary the order of the interface, IPL, and cover rows.
    while lines.rows:
        if "interface_source" not in entry and (source := interface_source(lines)):
            entry["interface_source"] = source
        elif "ipl_sources" not in entry and (
            ipl := lines.take(r"(\d+) IPL sources? \[(.+)\]")
        ):
            entry["ipl_sources"] = int(ipl[1])
            entry["ipl_flags"] = [] if ipl[2] == "no flags" else flags(ipl[2])
        elif "cover" not in entry and (
            cover := lines.take(
                rf"Dependent covered prefix type (.+?),? cover ({IPV4_PREFIX})"
            )
        ):
            entry["dependent_covered_prefix_type"] = cover[1]
            entry["cover"] = cover[2]
        else:
            break


def _modern(lines: CefLines, entry: CefDetail, header: re.Match[str]) -> None:
    if attributes := header[4]:
        row = re.fullmatch(
            r"(?:flags (\[[^\]]+\]|[^\[\]]+?)(?:, )?)?(?:(\S+) sharing)?", attributes
        )
        if not row:
            raise ValueError(f"Invalid CEF attributes: {header[0]}")
        if row[1]:
            entry["flags"] = flags(row[1])
        if row[2]:
            entry["sharing"] = row[2]
    _sources(lines, entry)
    _dependencies(lines, entry)
    if via := lines.value(rf"recursive via ({LOOKUP})"):
        entry["recursive_via"] = via
    if hops := _next_hops(lines):
        entry["next_hops"] = hops
    elif action := lines.take(rf"(\S+) (?:for|to) ({INTERFACE_NAME})"):
        entry["action"] = action[1]
        entry["interface"] = interface(action[2])
    elif simple := lines.take(r"no route|[A-Za-z][\w-]*"):
        entry["action"] = simple[0]


def _prefixes(lines: CefLines) -> dict[str, CefDetail]:
    prefixes: dict[str, CefDetail] = {}
    pattern = rf"({IPV4_PREFIX}), (?:version (\d+), )?epoch (\d+)(?:, (.+))?"
    while row := lines.take(pattern):
        if row[1] in prefixes:
            raise ValueError(f"Duplicate CEF prefix: {row[0]}")
        entry: CefDetail = {"epoch": int(row[3])}
        if row[2]:
            entry["version"] = int(row[2])
            _legacy(lines, entry, row[4])
        else:
            _modern(lines, entry, row)
        prefixes[row[1]] = entry
    if not prefixes:
        raise ValueError(f"Expected CEF prefix: {lines.next_line}")
    return prefixes


def _table(lines: CefLines) -> DetailTable:
    summary: CefTable = {}
    table_counts(lines, summary)
    table: DetailTable = {"summary": summary, "prefixes": {}}
    if network := lines.value(rf"Default network ({IPV4_PREFIX})"):
        table["default_network"] = network
    table_epoch(lines, summary)
    if lines.take("Non-stop forwarding:"):
        before = lines.expect(r"(\d+) routes at switchover")
        status = lines.expect(r"Switchover (.+)")
        after = lines.expect(
            r"(\d+) routes available after convergence and purge \((\d+) purged\)"
        )
        table["non_stop_forwarding"] = {
            "routes_at_switchover": int(before[1]),
            "switchover": status[1],
            "routes_after_convergence_and_purge": int(after[1]),
            "purged": int(after[2]),
        }
    table["prefixes"] = _prefixes(lines)
    return table


@register(OS.CISCO_IOS, "show ip cef detail")
@register(OS.CISCO_IOSXE, "show ip cef detail")
@register(
    OS.CISCO_IOSXE,
    rf"show ip cef vrf (?P<vrf>[^\s|]+) (?P<prefix>{LOOKUP}) detail",
    doc_template="show ip cef vrf <vrf> <prefix> detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip cef (?P<prefix>{LOOKUP}) detail",
    doc_template="show ip cef <prefix> detail",
)
class ShowIpCefDetailParser(
    BaseParser[ShowIpCefDetailResult, "ShowIpCefDetailResultWithNulls"]
):
    """Parse IOS and IOS-XE IPv4 CEF detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpCefDetailResult:
        """Read a lookup, a VRF table, or classic switching statistics and routes."""
        lines = CefLines(output)
        result: ShowIpCefDetailResult = {}
        if status := lines.value(r"IPv4 CEF is (.+)"):
            result["status"] = status
            vrfs: dict[str, DetailTable] = {}
            while lines.rows:
                name = lines.expect(r"VRF (\S+?):?")[1]
                if name in vrfs:
                    raise ValueError(f"Duplicate VRF: {name}")
                vrfs[name] = _table(lines)
            if not vrfs:
                raise ValueError("Missing CEF table")
            result["vrfs"] = vrfs
        else:
            if lines.next_line.startswith("IP CEF with switching"):
                result["switching"] = _switching(lines)
            result["prefixes"] = _prefixes(lines)
        lines.finish()
        return result
