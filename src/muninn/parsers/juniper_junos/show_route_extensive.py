"""Parser for 'show route extensive' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    PREFIX,
    TABLE,
    Destination,
    PathAttributes,
    TableCounts,
    TableName,
    blocks,
    counters,
    insert_unique,
    output_lines,
    path_attribute,
    table_counts,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_route_extensive import (
        ShowRouteExtensiveResultWithNulls,
    )


PageNumber = Annotated[str, SchemaDoc("BGP advertisement page number.")]
PageIndex = Annotated[str, SchemaDoc("Index within an advertisement page.")]
BitNumber = Annotated[str, SchemaDoc("Announcement bit number.")]


class LsaEntry(TypedDict):
    """OSPF external advertisement for this destination."""

    protocol: str
    realm: NotRequired[str]
    area: str
    lsa_id: str
    lsa_type: str


class Advertisement(TypedDict):
    """An advertisement page entry and its path vector."""

    group: str
    type: str
    entry_type: int
    value: str
    entry_name: str
    advertised_metrics: NotRequired[PathAttributes]
    path: NotRequired[str]
    from_peer: NotRequired[str]
    vector_length: NotRequired[int]
    vector_value: NotRequired[int]


class NextHopEntry(TypedDict, total=False):
    """Forwarding next hop and its optional MPLS operations."""

    next_hop_type: str
    next_hop_index: int
    to: str
    via: str
    weight: str
    selected: bool
    session_id: str
    label_operations: list[str]
    label_ttl_actions: list[str]
    load_balance_labels: list[str]
    label_element_ptr: str
    label_parent_element_ptr: str
    label_element_references: int
    label_element_child_references: int
    label_element_lsp_id: int


class IndirectHop(TypedDict):
    """Protocol next hop and indirect forwarding information."""

    protocol_next_hop: str
    metric: NotRequired[int]
    indirect_next_hop: NotRequired[str]
    index: NotRequired[int]
    inh_session_id: NotRequired[str]
    forwarding_next_hop_count: NotRequired[int]
    next_hops: NotRequired[list[NextHopEntry]]


class OriginatingRib(TypedDict):
    """Originating RIB for a resolved destination."""

    metric: NotRequired[int]
    node_path_count: NotRequired[int]
    forwarding_next_hop_count: NotRequired[int]
    next_hops: NotRequired[list[NextHopEntry]]


class RouteEntry(TypedDict):
    """A protocol path, including its immediate and indirect next hops."""

    protocol: str
    preference: NotRequired[int]
    preference2: NotRequired[int]
    active: NotRequired[bool]
    next_hop_type: NotRequired[str]
    next_hop_index: NotRequired[int]
    address: NotRequired[str]
    next_hop_reference_count: NotRequired[int]
    source: NotRequired[str]
    next_hops: NotRequired[list[NextHopEntry]]
    protocol_next_hop: NotRequired[str]
    indirect_next_hop: NotRequired[str]
    indirect_next_hop_index: NotRequired[int]
    inh_session_id: NotRequired[str]
    state: NotRequired[str]
    inactive_reason: NotRequired[str]
    local_as: NotRequired[str]
    peer_as: NotRequired[str]
    age: NotRequired[str]
    metric: NotRequired[int]
    metric2: NotRequired[int]
    tag: NotRequired[int]
    validation_state: NotRequired[str]
    area: NotRequired[str]
    task: NotRequired[str]
    announcement_bit_count: NotRequired[int]
    announcement_bits: NotRequired[dict[BitNumber, str]]
    as_path: NotRequired[str]
    communities: NotRequired[list[str]]
    cluster_list: NotRequired[list[str]]
    originator_id: NotRequired[str]
    status: NotRequired[str]
    local_preference: NotRequired[int]
    router_id: NotRequired[str]
    indirect_next_hop_count: NotRequired[int]
    indirect_next_hops: NotRequired[list[IndirectHop]]
    originating_ribs: NotRequired[dict[TableName, dict[Destination, OriginatingRib]]]


class PrefixEntry(TypedDict):
    """Prefix counts, task-specific information, and protocol paths."""

    entries: NotRequired[int]
    announced: NotRequired[int]
    state: NotRequired[str]
    krt_destination: NotRequired[str]
    krt_next_hop: NotRequired[str]
    krt_list: NotRequired[list[str]]
    lsa: NotRequired[LsaEntry]
    pages: NotRequired[dict[PageNumber, dict[PageIndex, Advertisement]]]
    routes: NotRequired[list[RouteEntry]]


class RoutingTableEntry(TableCounts):
    """RIB totals with optional extensive route entries."""

    prefixes: NotRequired[dict[Destination, PrefixEntry]]


ShowRouteExtensiveResult = dict[TableName, RoutingTableEntry]


_PATH = re.compile(rf"(\*)?(\S+)\s+Preference:\s+({COUNT})(?:/(-?\d+|{COUNT}))?")
_STATE = re.compile(r"State:\s+<([^>]*)>")
_KRT = re.compile(r"KRT in-kernel\s+(\S+\s*/\d+)\s+->\s+\{(list:)?([^}]*)\}")
_LSA = re.compile(
    r"(\S+)(?: realm (\S+))? area\s*:\s*(\S+),\s*"
    r"LSA ID\s*:\s*(\S+),\s*LSA type\s*:\s*(\S+)"
)
_PAGE = re.compile(
    r"Page (\d+) idx (\d+), \(group (\S+) type (\S+)\) "
    r"Type (\d+) val (\S+) \((\S+)\)"
)


def _advertisement(m: re.Match[str], rows: list[str]) -> Advertisement:
    entry = Advertisement(
        group=m[3], type=m[4], entry_type=int(m[5]), value=m[6], entry_name=m[7]
    )
    metrics: dict[str, object] = {}
    for line in rows:
        if line == "Advertised metrics:" and "advertised_metrics" not in entry:
            entry["advertised_metrics"] = cast(PathAttributes, metrics)
        elif (field := re.fullmatch(r"Path (\S+)", line)) and "path" not in entry:
            entry["path"] = field[1]
        elif (field := re.fullmatch(r"from (\S+)", line)) and "from_peer" not in entry:
            entry["from_peer"] = field[1]
        elif (
            field := re.fullmatch(r"Vector len (\d+)\.\s+Val: (\d+)", line)
        ) and "vector_length" not in entry:
            entry["vector_length"] = int(field[1])
            entry["vector_value"] = int(field[2])
        elif "advertised_metrics" not in entry or not path_attribute(line, metrics):
            raise ValueError(f"Invalid BGP advertisement: {line}")
    return entry


def _kernel_route(prefix: PrefixEntry, m: re.Match[str]) -> None:
    prefix["krt_destination"] = "".join(m[1].split())
    # Junos prints a single target, an explicit list, or empty braces.
    if m[2] or not m[3].strip():
        prefix["krt_list"] = [s.strip() for s in m[3].split(",") if s.strip()]
    else:
        prefix["krt_next_hop"] = m[3].strip()


def _prefix_fields(prefix: PrefixEntry, rows: list[str]) -> None:
    for i, line in enumerate(rows):
        if _PAGE.fullmatch(line):
            for page, details in blocks(rows[i:], _PAGE):
                entries = prefix.setdefault("pages", {}).setdefault(page[1], {})
                insert_unique(entries, page[2], _advertisement(page, details), page[0])
            return
        if line == "TSI:":
            continue
        if (m := _STATE.fullmatch(line)) and "state" not in prefix:
            if populated(m[1]):
                prefix["state"] = m[1]
        elif (m := _KRT.fullmatch(line)) and "krt_destination" not in prefix:
            _kernel_route(prefix, m)
        elif (m := _LSA.fullmatch(line)) and "lsa" not in prefix:
            lsa = LsaEntry(protocol=m[1], area=m[3], lsa_id=m[4], lsa_type=m[5])
            if m[2]:
                lsa["realm"] = m[2]
            prefix["lsa"] = lsa
        else:
            raise ValueError(f"Unexpected prefix information: {line}")


_HOP_TYPE = re.compile(rf"Next hop type:\s+([^,]+)(?:,\s+Next hop index:\s+({COUNT}))?")
_HOP = re.compile(r"Next ?hop:\s+(?:(\S+) )?via (\S+?)(?: weight (\S+?))?(, selected)?")
_INDIRECT = re.compile(r"Indirect next hop:\s+(\S+)\s+(\S+)\s+INH Session ID:\s+(\S+)")
_ORIGIN = re.compile(r"(\S+/\d+) Originating RIB:\s+(\S+)")
_HOP_FIELDS = {
    "Session Id": "session_id",
    "Label element ptr": "label_element_ptr",
    "Label parent element ptr": "label_parent_element_ptr",
    "Label element references": "label_element_references",
    "Label element child references": "label_element_child_references",
    "Label element lsp id": "label_element_lsp_id",
}


def _integer(value: str, line: str) -> int:
    if not value.isdecimal():
        raise ValueError(f"Invalid integer in route: {line}")
    return int(value)


def _hop_field(line: str, hop: dict[str, object]) -> None:
    label, sep, text = line.partition(":")
    text = text.strip()
    if not sep or not text:
        raise ValueError(f"Invalid next hop field: {line}")
    if label in _HOP_FIELDS:
        key = _HOP_FIELDS[label]
        if populated(text):
            value = (
                _integer(text, line) if key.endswith(("references", "lsp_id")) else text
            )
            insert_unique(hop, key, value, line)
    elif label in {"Label operation", "Label TTL action"}:
        key = "label_operations" if label == "Label operation" else "label_ttl_actions"
        if populated(text):
            insert_unique(hop, key, re.split(r",\s*", text), line)
    elif label == "Load balance label":
        if text == "None;":
            return
        if not re.fullmatch(r"(?:Label \d+: None;\s*)+", text):
            raise ValueError(f"Invalid load balance labels: {line}")
        insert_unique(
            hop, "load_balance_labels", re.findall(r"Label (\d+):", text), line
        )
    elif label == "Interface" and populated(text):
        insert_unique(
            hop, "via", canonical_interface_name(text, os=OS.JUNIPER_JUNOS), line
        )
    else:
        raise ValueError(f"Invalid next hop field: {line}")


def _hop_address(current: dict[str, object], m: re.Match[str]) -> None:
    if populated(m[2]):
        current["via"] = canonical_interface_name(m[2], os=OS.JUNIPER_JUNOS)
    if populated(m[1]):
        current["to"] = m[1]
    if populated(m[3]):
        current["weight"] = m[3]
    if m[4]:
        current["selected"] = True


def _next_hops(lines: list[str]) -> list[NextHopEntry]:
    hops: list[NextHopEntry] = []
    current: dict[str, object] = {}
    for line in lines:
        if m := _HOP_TYPE.fullmatch(line):
            insert_unique(current, "next_hop_type", m[1], line)
            if populated(m[2]):
                current["next_hop_index"] = int(m[2])
        elif (m := _HOP.fullmatch(line)) or line == "Next hop:":
            if m:
                _hop_address(current, m)
            hops.append(cast(NextHopEntry, current))
            current = {}
        elif hops:
            _hop_field(line, cast(dict[str, object], hops[-1]))
        else:
            raise ValueError(f"Invalid next hop: {line}")
    if current or any(not hop for hop in hops):
        raise ValueError(f"Missing next hop: {lines[-1]}")
    return hops


def _indirect_hops(rows: list[str]) -> list[IndirectHop]:
    hops: list[IndirectHop] = []
    protocol = re.compile(rf"Protocol next hop:\s+(\S+)(?:\s+Metric:\s+({COUNT}))?")
    for m, details in blocks(rows, protocol):
        hop = IndirectHop(protocol_next_hop=m[1])
        if populated(m[2]):
            hop["metric"] = int(m[2])
        for i, line in enumerate(details):
            if (
                indirect := _INDIRECT.fullmatch(line)
            ) and "indirect_next_hop" not in hop:
                hop["indirect_next_hop"] = indirect[1]
                if populated(indirect[2]):
                    hop["index"] = _integer(indirect[2], line)
                hop["inh_session_id"] = indirect[3]
            elif count := re.fullmatch(
                r"Indirect path forwarding next hops:\s+(\d+)", line
            ):
                hop["forwarding_next_hop_count"] = int(count[1])
                hop["next_hops"] = _next_hops(details[i + 1 :])
                break
            else:
                raise ValueError(f"Invalid indirect next hop: {line}")
        hops.append(hop)
    return hops


def _originating_ribs(rows: list[str]) -> dict[str, dict[str, OriginatingRib]]:
    ribs: dict[str, dict[str, OriginatingRib]] = {}
    for m, details in blocks(rows, _ORIGIN):
        rib = OriginatingRib()
        for i, line in enumerate(details):
            if (
                node := re.fullmatch(
                    rf"(?:Metric:\s+({COUNT})\s+)?Node path count:\s+({COUNT})", line
                )
            ) and not rib:
                if populated(node[1]):
                    rib["metric"] = int(node[1])
                if populated(node[2]):
                    rib["node_path_count"] = int(node[2])
            elif count := re.fullmatch(r"Forwarding nexthops:\s+(\d+)", line):
                rib["forwarding_next_hop_count"] = int(count[1])
                rib["next_hops"] = _next_hops(details[i + 1 :])
                break
            else:
                raise ValueError(f"Invalid originating RIB: {line}")
        insert_unique(ribs.setdefault(m[2], {}), m[1], rib, m[0])
    return ribs


_AGE = re.compile(
    rf"Age:\s+((?:\d+[wd](?:\d+d)?\s+)?\S+)(?:\s+Metric:\s+({COUNT}))?"
    rf"(?:\s+Metric2:\s+({COUNT}))?(?:\s+Tag:\s+({COUNT}))?"
)
_AS = re.compile(r"Local AS:\s+(\S+)(?:\s+Peer AS:\s+(\S+))?")
_BITS = re.compile(r"Announcement bits \((\d+)\):\s+(.+)")
_SCALARS = {
    "Address": "address",
    "Next-hop reference count": "next_hop_reference_count",
    "Source": "source",
    "Protocol next hop": "protocol_next_hop",
    "Inactive reason": "inactive_reason",
    "Validation State": "validation_state",
    "Area": "area",
    "Task": "task",
    "Tag": "tag",
    "Router ID": "router_id",
}


def _announcement_bits(text: str) -> dict[str, str]:
    bits: dict[str, str] = {}
    for item in re.split(r"\s+(?=\d+-)", text):
        key, _, value = item.partition("-")
        if not key.isdecimal() or not value:
            raise ValueError(f"Invalid announcement bit: {text}")
        insert_unique(bits, key, value, item)
    return bits


def _route_values(line: str, entry: dict[str, object]) -> bool:
    label, sep, text = line.partition(":")
    if sep and label in _SCALARS and text.strip():
        key = _SCALARS[label]
        value = text.strip()
        if populated(value):
            number = key in {"tag", "next_hop_reference_count"}
            insert_unique(entry, key, _integer(value, line) if number else value, line)
    elif m := _AGE.fullmatch(line):
        if populated(m[1]):
            insert_unique(entry, "age", m[1], line)
        for key, value in zip(
            ("metric", "metric2", "tag"), m.groups()[1:], strict=True
        ):
            if populated(value):
                insert_unique(entry, key, int(value), line)
    elif m := _AS.fullmatch(line):
        if populated(m[1]):
            insert_unique(entry, "local_as", m[1], line)
        if populated(m[2]):
            insert_unique(entry, "peer_as", m[2], line)
    else:
        return False
    return True


def _attributes(line: str, entry: dict[str, object]) -> None:
    if _route_values(line, entry):
        return
    if m := _STATE.fullmatch(line):
        if populated(m[1]):
            insert_unique(entry, "state", m[1], line)
    elif m := _BITS.fullmatch(line):
        insert_unique(entry, "announcement_bit_count", int(m[1]), line)
        insert_unique(entry, "announcement_bits", _announcement_bits(m[2]), line)
    elif m := _INDIRECT.fullmatch(line):
        insert_unique(entry, "indirect_next_hop", m[1], line)
        if populated(m[2]):
            entry["indirect_next_hop_index"] = _integer(m[2], line)
        entry["inh_session_id"] = m[3]
    elif (
        ("peer_as" in entry or "source" in entry)
        and ("as_path" in entry or "task" in entry)
        and "local_preference" not in entry
        and re.fullmatch(r"[^:\s]+", line)
    ):
        if populated(line):
            insert_unique(entry, "status", line, f"{entry.get('status', '')} {line}")
    elif line.partition(":")[0] not in {
        "AS path",
        "Localpref",
        "Communities",
        "Cluster list",
        "Originator ID",
    } or not path_attribute(line, entry):
        raise ValueError(f"Invalid route attribute: {line}")


def _resolution(entry: dict[str, object], count: str, rows: list[str]) -> None:
    if populated(count):
        entry["indirect_next_hop_count"] = int(count)
    split = next((i for i, row in enumerate(rows) if _ORIGIN.fullmatch(row)), len(rows))
    if split or count == "0":
        entry["indirect_next_hops"] = _indirect_hops(rows[:split])
    if split < len(rows):
        entry["originating_ribs"] = _originating_ribs(rows[split:])


def _route(m: re.Match[str], rows: list[str]) -> RouteEntry:
    entry: dict[str, object] = {"protocol": m[2]}
    entry.update(counters(("preference", "preference2"), m.groups(default="")[2:]))
    if m[1]:
        entry["active"] = True
    # The first type describes the route. A second describes its resolved hop.
    hops: list[str] = []
    for i, line in enumerate(rows):
        if _ORIGIN.fullmatch(line):
            entry["originating_ribs"] = _originating_ribs(rows[i:])
            break
        if count := re.fullmatch(rf"Indirect next hops:\s+({COUNT})", line):
            _resolution(entry, count[1], rows[i + 1 :])
            break
        if (kind := _HOP_TYPE.fullmatch(line)) and "next_hop_type" not in entry:
            entry["next_hop_type"] = kind[1]
            if populated(kind[2]):
                entry["next_hop_index"] = int(kind[2])
        elif line.startswith(
            (
                "Next hop:",
                "Next hop type:",
                "Interface:",
                "Session Id:",
                "Label ",
                "Load balance label:",
            )
        ):
            hops.append(line)
        else:
            _attributes(line, entry)
    if hops:
        entry["next_hops"] = _next_hops(hops)
    return cast(RouteEntry, entry)


def _prefix(m: re.Match[str], rows: list[str]) -> PrefixEntry:
    if m[1]:
        raise ValueError(f"Unexpected prefix marker in extensive output: {m[0]}")
    prefix = cast(PrefixEntry, counters(("entries", "announced"), m.groups()[2:]))
    start = next((i for i, line in enumerate(rows) if _PATH.fullmatch(line)), len(rows))
    _prefix_fields(prefix, rows[:start])
    for header, details in blocks(rows[start:], _PATH):
        try:
            route = _route(header, details)
        except ValueError as exc:
            raise ValueError(f"Invalid route under {m[0]}: {exc}") from exc
        routes = prefix.setdefault("routes", [])
        if route in routes:
            raise ValueError(f"Duplicate route: {header[0]}")
        routes.append(route)
    return prefix


@register(
    OS.JUNIPER_JUNOS,
    r"show route protocol (?P<protocol>[^\s|]+)(?: table (?P<table>[^\s|]+))?"
    r" extensive(?: (?P<destination>[^\s|]+))?",
    doc_template=(
        "show route protocol <protocol> [table <table>] extensive [<destination>]"
    ),
)
@register(
    OS.JUNIPER_JUNOS,
    r"show route (?P<route>[\da-f.:/]+) extensive",
    doc_template="show route <route> extensive",
)
@register(OS.JUNIPER_JUNOS, "show route extensive")
class ShowRouteExtensiveParser(
    BaseParser[ShowRouteExtensiveResult, "ShowRouteExtensiveResultWithNulls"]
):
    """Parse Junos extensive route output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRouteExtensiveResult:
        """Read prefix state, advertisements, and protocol paths."""
        result: ShowRouteExtensiveResult = {}
        for header, rows in blocks(output_lines(output), TABLE):
            table = RoutingTableEntry(**table_counts(header))
            for match, details in blocks(rows, PREFIX):
                insert_unique(
                    table.setdefault("prefixes", {}),
                    match[2],
                    _prefix(match, details),
                    match[0],
                )
            insert_unique(result, header[1], table, header[0])
        return result
