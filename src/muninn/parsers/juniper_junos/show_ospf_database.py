"""Parse Junos show ospf database output."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AdvertisingRouter,
    AreaId,
    InterfaceName,
    LinkStateId,
    Prefix,
    SchemaDoc,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ospf import (
    NUMBER,
    PLACEHOLDER,
    LsaType,
    TopologyName,
    apply_match,
    insert,
    lines,
    read_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ospf_database import (
        ShowOspfDatabaseResultWithNulls,
    )


LinkData = Annotated[str, SchemaDoc("Router LSA link data, address or mask.")]
LocalId = Annotated[str, SchemaDoc("Local OSPF3 interface ID.")]
NodeId = Annotated[str, SchemaDoc("OSPF topology node ID.")]
TlvName = Annotated[str, SchemaDoc("Opaque LSA TLV or field name.")]
Priority = Annotated[str, SchemaDoc("Bandwidth priority.")]
SidLabel = Annotated[str, SchemaDoc("Adjacency SID label.")]
TlvCode = Annotated[str, SchemaDoc("Type number of an invalid sub-TLV.")]


class TlvField(TypedDict):
    """An opaque LSA field and its type and length."""

    type: int
    length: int
    value: NotRequired[int | str]
    bandwidth_mbps: NotRequired[int]
    priorities_mbps: NotRequired[dict[Priority, int]]
    local: NotRequired[int]
    remote: NotRequired[int]


class SidTlv(TypedDict):
    """SID or label sub-TLV with named fields."""

    type: int
    length: int
    fields: dict[TlvName, TlvField]


class OpaqueTlv(TypedDict):
    """Router address, traffic engineering link, or segment routing TLV."""

    type: int
    length: int
    address: NotRequired[str]
    fields: NotRequired[dict[TlvName, TlvField]]
    prefix_sid: NotRequired[SidTlv]
    sid_label: NotRequired[SidTlv]
    adjacency_sids: NotRequired[dict[SidLabel, SidTlv]]
    invalid: NotRequired[dict[TlvCode, SidTlv]]


class RouterLink(TypedDict):
    """One link under a router LSA."""

    type: str
    type_number: int
    topology_count: NotRequired[int]
    default_metric: NotRequired[int]


class RouterLink3(TypedDict):
    """An OSPF3 link keyed by its local interface ID."""

    type: str
    type_number: int
    metric: NotRequired[int]
    neighbor_interface_id: str
    neighbor_id: str


class Node(TypedDict):
    """Reachability of a topology node."""

    type: str
    metric: NotRequired[int]
    state: str


class LsaTopology(TypedDict):
    """External, summary, or node information for a topology."""

    topology_id: str
    nodes: NotRequired[dict[NodeId, Node]]
    type: NotRequired[int | str]
    metric: NotRequired[int]
    forwarding_address: NotRequired[str]
    tag: NotRequired[str]


class LsaPrefix(TypedDict):
    """OSPF3 prefix options and route attributes."""

    prefix_options: str
    metric: NotRequired[int]
    type: NotRequired[int | str]


class Lsa(TypedDict):
    """One advertisement and any displayed contents or timers."""

    sequence: NotRequired[str]
    age: NotRequired[int]
    options: NotRequired[str]
    checksum: NotRequired[str]
    length: NotRequired[int]
    self_originated: NotRequired[bool]
    bits: NotRequired[str]
    link_count: NotRequired[int]
    links: NotRequired[dict[LinkStateId, dict[LinkData, RouterLink]]]
    interface_links: NotRequired[dict[LocalId, RouterLink3]]
    mask: NotRequired[str]
    attached_routers: NotRequired[list[str]]
    topologies: NotRequired[dict[TopologyName, LsaTopology]]
    opaque_tlvs: NotRequired[dict[TlvName, OpaqueTlv]]
    nodes: NotRequired[dict[NodeId, Node]]
    ref_lsa_type: NotRequired[str]
    ref_lsa_id: NotRequired[str]
    ref_router_id: NotRequired[str]
    prefix_count: NotRequired[int]
    prefixes: NotRequired[dict[Prefix, LsaPrefix]]
    link_local_address: NotRequired[str]
    priority: NotRequired[int]
    gen_timer: NotRequired[str]
    aging_timer: NotRequired[str]
    installed_ago: NotRequired[str]
    expires_in: NotRequired[str]
    sent_ago: NotRequired[str]
    last_changed_ago: NotRequired[str]
    change_count: NotRequired[int]
    ours: NotRequired[bool]
    te_link_id: NotRequired[str]


LsaTable = dict[LsaType, dict[LinkStateId, dict[AdvertisingRouter, Lsa]]]


class AreaDatabase(TypedDict):
    """Area and link-local databases for an OSPF area."""

    lsas: NotRequired[LsaTable]
    interfaces: NotRequired[dict[InterfaceName, LsaTable]]


class ShowOspfDatabaseResult(TypedDict):
    """LSAs grouped by the printed database scope."""

    areas: NotRequired[dict[AreaId, AreaDatabase]]
    as_scope: NotRequired[LsaTable]
    lsas: NotRequired[LsaTable]


_AREA = re.compile(r"OSPF3? database, Area (\S+)")
_INTERFACE = re.compile(r"OSPF3 Link-Local database, interface (\S+) Area (\S+)")
_AS = re.compile(r"OSPF3? AS SCOPE link state database")
_COLUMNS = re.compile(r"Type\s+ID\s+Adv Rtr\s+Seq\s+Age\s+(Opt\s+)?Cksum\s+Len")
# A full-width type like OpaqArea can touch the self-originated marker.
_HEX = rf"(?:0x[\da-fA-F]+|{PLACEHOLDER})"
_ROW = re.compile(
    r"([^\s*]+)(?=\s|\*)\s*(\*?)"
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+"
    rf"(?P<sequence>{_HEX})\s+(?P<age>{NUMBER})\s+"
    rf"(?:(?P<options>{_HEX})\s+)?(?P<checksum>{_HEX})\s+(?P<length>{NUMBER})"
)
_FIELDS = (
    re.compile(rf"bits (?P<bits>\S+), link count (?P<link_count>{NUMBER})"),
    re.compile(r"bits (?P<bits>\S+), Options (?P<options>\S+)"),
    re.compile(r"mask (?P<mask>\S+)"),
    re.compile(rf"Options (?P<options>\S+)(?:, Priority (?P<priority>{NUMBER}))?"),
    re.compile(
        r"Ref-lsa-type (?P<ref_lsa_type>\S+), Ref-lsa-id (?P<ref_lsa_id>\S+), "
        r"Ref-router-id (?P<ref_router_id>\S+)"
    ),
    re.compile(rf"Prefix-count (?P<prefix_count>{NUMBER})"),
    re.compile(r"(?P<link_local_address>[a-fA-F\d]+:[a-fA-F\d:]+)"),
    re.compile(r"Gen timer (?P<gen_timer>\S+)"),
    re.compile(r"Aging timer (?P<aging_timer>\S+)"),
    re.compile(
        r"Installed (?P<installed_ago>[^,]+) ago, expires in (?P<expires_in>[^,]+)"
        r"(?:, sent (?P<sent_ago>.+) ago)?"
    ),
    re.compile(
        r"Last changed (?P<last_changed_ago>.+) ago, Change count: "
        rf"(?P<change_count>{NUMBER})(?:, (?P<ours>Ours))?"
        r"(?:, TE Link ID: (?P<te_link_id>\d+))?"
    ),
)

_TLV = re.compile(r"(.+?) \((\d+)\),\s+length (\d+):")
_BANDWIDTH = re.compile(r"Priority (\d+), (\d+)Mbps")
_SID_FIELDS = {
    "Adjacency Sid": ("Flags", "MT ID", "Weight", "Label"),
    "Invalid": ("Flags", "MT ID", "Weight", "Label"),
    "Prefix Sid": ("Flags", "MT ID", "Algorithm", "SID"),
    "SID/Label": ("Label",),
}


def _take(rows: deque[str], pattern: re.Pattern[str], after: str) -> re.Match[str]:
    line = rows.popleft() if rows else ""
    if match := pattern.fullmatch(line):
        return match
    raise ValueError(f"Expected continuation after {after!r}, got {line!r}")


def _field(header: re.Match[str], rows: deque[str]) -> TlvField:
    field = TlvField(type=int(header[2]), length=int(header[3]))
    if header[1] == "UnRsvBW":
        priorities: dict[str, int] = {}
        while rows and (match := _BANDWIDTH.fullmatch(rows[0])):
            insert(priorities, match[1], int(match[2]), rows.popleft())
        if not priorities:
            raise ValueError(
                f"Expected priority after {header.string}: {next(iter(rows), '')}"
            )
        field["priorities_mbps"] = priorities
        return field
    line = rows.popleft() if rows else ""
    if match := re.fullmatch(r"Local (\d+), Remote (\d+)", line):
        field.update(local=int(match[1]), remote=int(match[2]))
    elif match := re.fullmatch(r"(\d+)Mbps", line):
        field["bandwidth_mbps"] = int(match[1])
    elif line.isdecimal():
        field["value"] = int(line)
    elif re.fullmatch(rf"0x[\da-fA-F]+|{IPV4_ADDRESS}", line):
        field["value"] = line
    else:
        raise ValueError(f"Unexpected TLV value after {header.string}: {line}")
    return field


def _sid(tlv: OpaqueTlv, header: re.Match[str], rows: deque[str]) -> None:
    sid = SidTlv(type=int(header[2]), length=int(header[3]), fields={})
    for name in _SID_FIELDS[header[1]]:
        sub = _take(rows, _TLV, header.string)
        if sub[1] != name:
            raise ValueError(f"Expected {name} in {header[1]}: {sub.string}")
        sid["fields"][name] = _field(sub, rows)
    if (header[1] == "Prefix Sid" and "prefix_sid" in tlv) or (
        header[1] == "SID/Label" and "sid_label" in tlv
    ):
        raise ValueError(f"Duplicate sub-TLV: {header.string}")
    if header[1] == "Adjacency Sid":
        label = str(sid["fields"]["Label"]["value"])
        insert(tlv.setdefault("adjacency_sids", {}), label, sid, header.string)
    elif header[1] == "Invalid":
        insert(tlv.setdefault("invalid", {}), header[2], sid, header.string)
    elif header[1] == "Prefix Sid":
        tlv["prefix_sid"] = sid
    else:
        tlv["sid_label"] = sid


def _opaque(rows: deque[str]) -> dict[str, OpaqueTlv]:
    # Some sub-TLVs and their values have the same indentation. The printed
    # TLV headers delimit the groups even in these captures.
    tlvs: dict[str, OpaqueTlv] = {}
    tlv = None
    while rows and (header := _TLV.fullmatch(rows[0])):
        line = rows.popleft()
        name = header[1]
        if name in {
            "RtrAddr",
            "Link",
            "SR-Algorithm",
            "SID/Label Range",
            "Extended Link",
            "Extended Prefix",
        }:
            tlv = OpaqueTlv(type=int(header[2]), length=int(header[3]))
            insert(tlvs, name, tlv, line)
            if name == "RtrAddr":
                tlv["address"] = _take(rows, re.compile(IPV4_ADDRESS), line)[0]
        elif tlv is None:
            raise ValueError(f"Unexpected opaque LSA header: {line}")
        elif name in _SID_FIELDS:
            _sid(tlv, header, rows)
        else:
            insert(tlv.setdefault("fields", {}), name, _field(header, rows), line)
    if not tlvs:
        raise ValueError(f"Expected opaque TLV: {next(iter(rows), '')}")
    return tlvs


_LINK = re.compile(r"id (\S+), data (\S+), Type (\S+) \((\d+)\)")
_LINK_METRIC = re.compile(rf"Topology count: ({NUMBER}), Default metric: ({NUMBER})")
_LINK3 = re.compile(rf"Type (\S+) \((\d+)\), Metric ({NUMBER})")
_LINK_IDS = re.compile(r"Loc-If-Id (\d+), Nbr-If-Id (\d+), Nbr-Rtr-Id (\S+)")
_NODE = re.compile(rf"Type: (\S+), Node ID: ([^, ]+)(?:, Metric: ({NUMBER}), (.+))?")
_METRIC = re.compile(rf"Metric: ({NUMBER}), (.+)")
_EXTERNAL = (
    re.compile(
        rf"Type: (?P<type>\S+), Metric: (?P<metric>{NUMBER}), "
        r"Fwd addr: (?P<forwarding_address>\S+), Tag: (?P<tag>\S+)"
    ),
)
_TOPOLOGY = re.compile(rf"Topology (\S+) \(ID (\d+)\)(?: -> Metric: ({NUMBER}))?")
_PREFIX = re.compile(r"Prefix (\S+/\d+)(?: Prefix-options (\S+))?")
_PREFIX_OPTIONS = re.compile(
    rf"Prefix-options (\S+), Metric ({NUMBER})(?:, Type ([^, ]+),)?"
)


def _link(lsa: Lsa, match: re.Match[str], rows: deque[str]) -> None:
    metric = _take(rows, _LINK_METRIC, match.string)
    link = RouterLink(
        type=match[3],
        type_number=int(match[4]),
    )
    if metric[1].isdecimal():
        link["topology_count"] = int(metric[1])
    if metric[2].isdecimal():
        link["default_metric"] = int(metric[2])
    by_data = lsa.setdefault("links", {}).setdefault(match[1], {})
    insert(by_data, match[2], link, match.string)


def _link3(lsa: Lsa, match: re.Match[str], rows: deque[str]) -> None:
    ids = _take(rows, _LINK_IDS, match.string)
    link = RouterLink3(
        type=match[1],
        type_number=int(match[2]),
        neighbor_interface_id=ids[2],
        neighbor_id=ids[3],
    )
    if match[3].isdecimal():
        link["metric"] = int(match[3])
    insert(lsa.setdefault("interface_links", {}), ids[1], link, ids.string)


def _node(nodes: dict[str, Node], match: re.Match[str], rows: deque[str]) -> None:
    metric, state = match[3], match[4]
    if metric is None:
        metric, state = _take(rows, _METRIC, match.string).groups()
    node = Node(type=match[1], state=state)
    if metric.isdecimal():
        node["metric"] = int(metric)
    insert(nodes, match[2], node, match.string)


def _topology(lsa: Lsa, match: re.Match[str], rows: deque[str]) -> None:
    topology = LsaTopology(topology_id=match[2])
    insert(lsa.setdefault("topologies", {}), match[1], topology, match.string)
    if match[3] is not None:
        if match[3].isdecimal():
            topology["metric"] = int(match[3])
    elif rows and read_fields(topology, rows[0], _EXTERNAL, {"type", "metric"}):
        rows.popleft()
    else:
        while rows and (node := _NODE.fullmatch(rows[0])):
            rows.popleft()
            _node(topology.setdefault("nodes", {}), node, rows)


def _prefix(lsa: Lsa, match: re.Match[str], rows: deque[str]) -> None:
    if match[2]:
        prefix = LsaPrefix(prefix_options=match[2])
    else:
        options = _take(rows, _PREFIX_OPTIONS, match.string)
        prefix = LsaPrefix(prefix_options=options[1])
        if options[2].isdecimal():
            prefix["metric"] = int(options[2])
        if options[3] and not re.fullmatch(PLACEHOLDER, options[3]):
            prefix["type"] = int(options[3]) if options[3].isdecimal() else options[3]
    insert(lsa.setdefault("prefixes", {}), match[1], prefix, match.string)


def _add_opaque(lsa: Lsa, rows: deque[str]) -> None:
    if "opaque_tlvs" in lsa:
        raise ValueError("Duplicate Opaque LSA block")
    lsa["opaque_tlvs"] = _opaque(rows)


def _counts(lsa: Lsa, line: str) -> None:
    if line == "Prefix-count 0":
        if "prefixes" in lsa:
            raise ValueError(f"Prefix count after prefixes: {line}")
        lsa["prefixes"] = {}


def _detail(lsa: Lsa, line: str, rows: deque[str]) -> None:
    if read_fields(
        lsa, line, _FIELDS, {"link_count", "priority", "prefix_count", "change_count"}
    ):
        _counts(lsa, line)
    elif line == "Opaque LSA":
        _add_opaque(lsa, rows)
    elif match := re.fullmatch(r"[Aa]ttached router (\S+)", line):
        attached = lsa.setdefault("attached_routers", [])
        if match[1] in attached:
            raise ValueError(f"Duplicate attached router: {line}")
        attached.append(match[1])
    elif match := _TOPOLOGY.fullmatch(line):
        _topology(lsa, match, rows)
    elif match := _NODE.fullmatch(line):
        _node(lsa.setdefault("nodes", {}), match, rows)
    elif match := _LINK.fullmatch(line):
        _link(lsa, match, rows)
    elif match := _LINK3.fullmatch(line):
        _link3(lsa, match, rows)
    elif match := _PREFIX.fullmatch(line):
        _prefix(lsa, match, rows)
    else:
        raise ValueError(f"Unexpected OSPF database detail: {line}")


def _advertisement(table: LsaTable, match: re.Match[str], has_options: bool) -> Lsa:
    if match["options"] and not has_options:
        raise ValueError(f"Wrong number of LSA columns: {match.string}")
    lsa = Lsa()
    apply_match(lsa, match, {"age", "length"})
    # Distinguish a blank checksum from a blank Opt column by the gap after Age.
    if (
        has_options
        and not match["options"]
        and "checksum" in lsa
        and match.start("checksum") - match.end("age") < 5
    ):
        lsa["options"] = lsa.pop("checksum")
    if match[2]:
        lsa["self_originated"] = True
    routers = table.setdefault(match[1], {}).setdefault(match[3], {})
    return insert(routers, match[4], lsa, match.string)


def _scope(result: ShowOspfDatabaseResult, line: str) -> LsaTable:
    if match := _AREA.fullmatch(line):
        area = result.setdefault("areas", {}).setdefault(match[1], {})
        return area.setdefault("lsas", {})
    if match := _INTERFACE.fullmatch(line):
        area = result.setdefault("areas", {}).setdefault(match[2], {})
        name = canonical_interface_name(match[1], os=OS.JUNIPER_JUNOS)
        return area.setdefault("interfaces", {}).setdefault(name, {})
    if _AS.fullmatch(line):
        return result.setdefault("as_scope", {})
    raise ValueError(f"Expected OSPF database scope: {line}")


def _parse_table(table: LsaTable, columns: re.Match[str], rows: deque[str]) -> None:
    lsa = None
    while rows:
        line = rows[0]
        if (
            _AREA.fullmatch(line)
            or _AS.fullmatch(line)
            or _INTERFACE.fullmatch(line)
            or _COLUMNS.fullmatch(line)
        ):
            break
        rows.popleft()
        if match := _ROW.fullmatch(line):
            lsa = _advertisement(table, match, bool(columns[1]))
        elif lsa is not None:
            _detail(lsa, line, rows)
        else:
            raise ValueError(f"Unexpected OSPF database row: {line}")
    if lsa is None:
        raise ValueError(f"No LSAs under {columns.string}")


@register(
    OS.JUNIPER_JUNOS,
    rf"show ospf3 database link advertising-router (?P<address>{IPV4_ADDRESS}) detail",
    doc_template="show ospf3 database link advertising-router <address> detail",
)
@register(OS.JUNIPER_JUNOS, "show ospf3 database network detail")
@register(
    OS.JUNIPER_JUNOS,
    r"show ospf3 database (?P<lsa_type>[^\s|]+) "
    rf"advertising-router (?P<address>{IPV4_ADDRESS}) extensive",
    doc_template="show ospf3 database <lsa-type> "
    "advertising-router <address> extensive",
)
@register(
    OS.JUNIPER_JUNOS,
    rf"show ospf3 database advertising-router (?P<address>{IPV4_ADDRESS}) extensive",
    doc_template="show ospf3 database advertising-router <address> extensive",
)
@register(OS.JUNIPER_JUNOS, "show ospf3 database external extensive")
@register(OS.JUNIPER_JUNOS, "show ospf3 database extensive")
@register(OS.JUNIPER_JUNOS, "show ospf3 database")
@register(
    OS.JUNIPER_JUNOS,
    rf"show ospf database network lsa-id (?P<lsa_id>{IPV4_ADDRESS}) detail",
    doc_template="show ospf database network lsa-id <lsa-id> detail",
)
@register(
    OS.JUNIPER_JUNOS,
    rf"show ospf database lsa-id (?P<lsa_id>{IPV4_ADDRESS}) detail",
    doc_template="show ospf database lsa-id <lsa-id> detail",
)
@register(OS.JUNIPER_JUNOS, "show ospf database opaque-area")
@register(OS.JUNIPER_JUNOS, "show ospf database advertising-router self detail")
@register(
    OS.JUNIPER_JUNOS,
    rf"show ospf database advertising-router (?P<address>{IPV4_ADDRESS}) extensive",
    doc_template="show ospf database advertising-router <address> extensive",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show ospf database (?P<lsa_type>[^\s|]+) extensive",
    doc_template="show ospf database <lsa-type> extensive",
)
@register(OS.JUNIPER_JUNOS, "show ospf database external extensive")
@register(OS.JUNIPER_JUNOS, "show ospf database extensive")
@register(OS.JUNIPER_JUNOS, "show ospf database")
class ShowOspfDatabaseParser(
    BaseParser[ShowOspfDatabaseResult, "ShowOspfDatabaseResultWithNulls"]
):
    """Parse Junos OSPF and OSPF3 link state databases."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfDatabaseResult:
        """Read each scope independently, retaining tables without a scope line."""
        result = ShowOspfDatabaseResult()
        rows = deque(lines(output))
        while rows:
            line = rows.popleft()
            if columns := _COLUMNS.fullmatch(line):
                table = result.setdefault("lsas", {})
            else:
                table = _scope(result, line)
                columns = _take(rows, _COLUMNS, line)
            _parse_table(table, columns, rows)
        if not result:
            raise ValueError("No OSPF database found")
        return result
