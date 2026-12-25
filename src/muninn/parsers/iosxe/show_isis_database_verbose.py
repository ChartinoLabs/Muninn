"""Parse 'show isis database verbose' on IOS-XE."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    FLEX,
    NUMBER,
    PREFIX_ATTR,
    SID_FLAGS,
    TAG,
    Algorithm,
    Level,
    PrefixAttributes,
    Sid,
    SystemId,
    check_key,
    fields,
    lines,
    number,
    prefix_attributes,
    read_fields,
    sections,
    sid,
)
from muninn.parsers.iosxe.show_isis_database_detail import (
    RouterCapEntry,
    SidStructureEntry,
    SrLocalBlock,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import IsisInstance, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_database_verbose import (
        ShowIsisDatabaseVerboseResultWithNulls,
    )


MetricType = Annotated[str, SchemaDoc("Flex algorithm metric type.")]
Priority = Annotated[str, SchemaDoc("Bandwidth pool priority.")]
SidValue = Annotated[str, SchemaDoc("Advertised SID value.")]
LspId = Annotated[str, SchemaDoc("Link state packet ID.")]


class FlexAlgorithm(TypedDict):
    """Flex algorithm definition for a metric type."""

    algorithm_type: str
    priority: int
    m_flag: NotRequired[int]
    exclude_any_ext_admin_group: NotRequired[list[str]]
    include_any_ext_admin_group: NotRequired[list[str]]
    include_all_ext_admin_group: NotRequired[list[str]]


class Srgb(TypedDict):
    """Segment routing global block and capability flags."""

    i_flag: int
    v_flag: int
    base: int
    range: int


class EndSid(TypedDict):
    """SRv6 End or End.X behavior and SID structure."""

    behavior: str
    flavors: str
    b_flag: NotRequired[int]
    s_flag: NotRequired[int]
    p_flag: NotRequired[int]
    algorithm: NotRequired[int]
    weight: NotRequired[int]
    sid_structure: NotRequired[SidStructureEntry]


class Locator(TypedDict):
    """SRv6 locator advertisement."""

    mt: str
    metric: int
    algorithm: int
    end_sids: NotRequired[dict[SidValue, EndSid]]


class Reachability(TypedDict):
    """IP or IPv6 prefix advertisement."""

    metric: NotRequired[int]
    subnet_mask: NotRequired[str]
    mt: NotRequired[str]
    prefix_attr: NotRequired[PrefixAttributes]
    prefix_sids: NotRequired[dict[Algorithm, Sid]]
    route_admin_tag: NotRequired[int]
    source_router_id: NotRequired[str]


class AdjacencySid(TypedDict):
    """Flags and weight for an advertised adjacency SID."""

    f_flag: int
    b_flag: int
    v_flag: int
    l_flag: int
    s_flag: int
    p_flag: int
    weight: int


class LinkAttributes(TypedDict, total=False):
    """Link measurements shared by basic and application-specific advertisements."""

    admin_weight: int
    uni_link_delay_min_max_a_bit: int
    uni_link_delay_min: int
    uni_link_delay_max: int
    uni_link_loss_percent: float
    uni_link_loss_status: str


class ApplicationAttributes(LinkAttributes):
    """Application-specific link attributes."""

    l_flag: int
    sa_length: int
    uda_length: int
    standard_applications: NotRequired[str]
    bit_mask: NotRequired[str]
    ext_admin_group: NotRequired[list[str]]
    admin_group: NotRequired[str]


class Link(LinkAttributes):
    """One advertised link to an intermediate system."""

    metric: NotRequired[int]
    type: str
    mt: NotRequired[str]
    local_interface_id: NotRequired[int]
    remote_interface_id: NotRequired[int]
    interface_ip_address: NotRequired[str]
    neighbor_ip_address: NotRequired[str]
    interface_ipv6_address: NotRequired[str]
    neighbor_ipv6_address: NotRequired[str]
    physical_link_bw_kbps: NotRequired[int]
    reservable_global_pool_bw_kbps: NotRequired[int]
    global_pool_bw_unreserved_kbps: NotRequired[dict[Priority, int]]
    adjacency_sids: NotRequired[dict[SidValue, AdjacencySid]]
    uni_link_delay_avg_a_bit: NotRequired[int]
    uni_link_delay_avg: NotRequired[int]
    uni_link_delay_var: NotRequired[int]
    affinity: NotRequired[str]
    extended_affinity: NotRequired[list[str]]
    asla: NotRequired[ApplicationAttributes]
    end_x_sids: NotRequired[dict[SidValue, EndSid]]


class VerboseLsp(TypedDict):
    """IS-IS LSP header, capabilities, and reachability TLVs."""

    sequence_number: str
    checksum: str
    holdtime: NotRequired[int]
    holdtime_received: NotRequired[int]
    att: int
    p_bit: int
    ol: int
    is_local: NotRequired[bool]
    lsp_index: NotRequired[int]
    area_address: NotRequired[str]
    nlpid: NotRequired[list[str]]
    topologies: NotRequired[list[str]]
    router_id: NotRequired[str]
    ip_address: NotRequired[str]
    ipv6_addresses: NotRequired[list[str]]
    ipv6_router_id: NotRequired[str]
    hostname: NotRequired[str]
    router_cap: NotRequired[RouterCapEntry]
    flex_algorithms: NotRequired[dict[Algorithm, dict[MetricType, FlexAlgorithm]]]
    sr_srgb: NotRequired[Srgb]
    sr_srlb: NotRequired[SrLocalBlock]
    segment_routing_algorithms: NotRequired[list[str]]
    node_msd: NotRequired[int]
    msd_srh_max_sl: NotRequired[int]
    msd_srh_max_end_pop: NotRequired[int]
    msd_srh_max_t_encaps: NotRequired[int]
    msd_srh_max_end_d: NotRequired[int]
    srv6_oflag: NotRequired[int]
    srv6_locators: NotRequired[dict[Prefix, Locator]]
    is_neighbors: NotRequired[dict[SystemId, list[Link]]]
    ip_reachability: NotRequired[dict[Prefix, list[Reachability]]]
    ipv6_reachability: NotRequired[dict[Prefix, Reachability]]


class ShowIsisDatabaseVerboseResult(TypedDict):
    """Verbose link state databases by tag, level, and LSP ID."""

    tags: dict[IsisInstance, dict[Level, dict[LspId, VerboseLsp]]]


_LEVEL = re.compile(r"IS-IS (Level-\d+) (?:Link State Database:|LSP (\S+))")
_COLUMNS = "LSPID LSP Seq Num LSP Checksum LSP Holdtime/Rcvd ATT/P/OL"
_LSP = re.compile(
    r"(\S+\.\w+-\w+)(?:\s*(\*)\s*|\s+)(0x[\da-fA-F]+)\s+(0x[\da-fA-F]+)\s+"
    rf"({NUMBER})/({NUMBER}|\*)\s+(\d+)/(\d+)/(\d+)(?:\s+\((\d+)\))?"
)
_TLV = re.compile(
    r"(?:Area Address:|NLPID:|Topology:|Router ID:|Router CAP:|Flex algorithm:|"
    r"Segment Routing(?: Algorithms| Local Block)?:|SRv6 Oflag:|Node-MSD|Hostname:|"
    r"Metric:|IP Address:|IPv6 Address:|IPv6 Router ID:|SRv6 Locator:).*"
)
_BASIC = (
    (r"Area Address:\s+(\S+)", "area_address"),
    (r"Router ID:\s+(\S+)", "router_id"),
    (r"IP Address:\s+(\S+)", "ip_address"),
    (r"IPv6 Router ID:\s+(\S+)", "ipv6_router_id"),
    (r"Hostname:\s+(\S+)", "hostname"),
    (r"SRv6 Oflag:(\d+)", "srv6_oflag"),
)
_MSD = (
    (r"MSD: (\d+)", "node_msd"),
    (r"MSD SRH Max SL: (\d+)", "msd_srh_max_sl"),
    (r"MSD SRH Max End Pop: (\d+)", "msd_srh_max_end_pop"),
    (r"MSD SRH Max T\.encaps: (\d+)", "msd_srh_max_t_encaps"),
    (r"MSD SRH Max End D: (\d+)", "msd_srh_max_end_d"),
)
_LINK = (
    (
        r"Local Interface ID: (\d+), Remote Interface ID: (\d+)",
        "local_interface_id remote_interface_id",
    ),
    (r"Interface IP Address: (\S+)", "interface_ip_address"),
    (r"Neighbor IP Address: (\S+)", "neighbor_ip_address"),
    (r"Interface IPV6 Address: (\S+)", "interface_ipv6_address"),
    (r"Neighbor IPV6 Address: (\S+)", "neighbor_ipv6_address"),
    (r"Physical LINK BW: (\d+) kbits/sec", "physical_link_bw_kbps"),
    (r"Reservable Global Pool BW: (\d+) kbits/sec", "reservable_global_pool_bw_kbps"),
    (
        r"Uni Link Delay\(Avg\.\) A-bit:(\d+) Value:(\d+)",
        "uni_link_delay_avg_a_bit uni_link_delay_avg",
    ),
    (r"Uni Link Delay\(Var\.\) Value:(\d+)", "uni_link_delay_var"),
    (r"Affinity: (\S+)", "affinity"),
)
_ATTRIBUTE = (
    (r"Admin\. Weight: (\d+)", "admin_weight"),
    (
        r"Uni Link Delay\(Min/Max\) A-bit:(\d+) Min:(\d+) Max:(\d+)",
        "uni_link_delay_min_max_a_bit uni_link_delay_min uni_link_delay_max",
    ),
)
_ASLA = (
    (r"Standard Applications:\s+(.+)", "standard_applications"),
    (r"Bit mask:\s+(\S+)", "bit_mask"),
    (r"Appl spec Admin Group: (\S+)", "admin_group"),
)
_ADJ = re.compile(
    r"Adjacency SID Value:(\d+) F:(\d+) B:(\d+) V:(\d+) "
    r"L:(\d+) S:(\d+) P:(\d+) Weight:(\d+)"
)
_END = re.compile(
    r"End(\.X)? SID: (\S+) (\S+) \(([^)]+)\)(?: B:(\d+) "
    r"S:(\d+) P:(\d+) Algorithm:(\d+) Weight:(\d+))?"
)
_STRUCTURE = re.compile(
    r"Block Length: (\d+), Node-ID Length: (\d+), "
    r"Func-Length: (\d+), Args-Length: (\d+)"
)
_METRIC = re.compile(rf"Metric:\s+({NUMBER})\s+(\S+)(?: \((\S+)\))? (\S+)(?: (\S+))?")
_PREFIX_SID = re.compile(rf"Prefix-SID Index: (\d+), Algorithm: ([^,]+), {SID_FLAGS}")


def _hex_words(rows: deque[str], row: str) -> list[str]:
    values: list[str] = []
    while rows and re.fullmatch(r"0x[\da-fA-F]+(?:\s+0x[\da-fA-F]+)*", rows[0]):
        values.extend(rows.popleft().split())
    if not values:
        raise ValueError(f"Missing hex values after {row}: {list(rows)[:1]}")
    return values


def _flex(lsp: VerboseLsp, match: re.Match[str], rows: deque[str]) -> None:
    algorithms = lsp.setdefault("flex_algorithms", {}).setdefault(match[1], {})
    check_key(algorithms, match[2], match[0])
    entry = FlexAlgorithm(algorithm_type=match[3], priority=int(match[4]))
    algorithms[match[2]] = entry
    while rows:
        row = rows.popleft()
        if row == "Flex-Algo Definition Flags:":
            flags = rows.popleft() if rows else ""
            if not (flag := re.fullmatch(r"M:(\d+)", flags)):
                raise ValueError(f"Invalid definition flags: {row} {flags}")
            fields(entry, flags, m_flag=int(flag[1]))
        elif group := re.fullmatch(
            r"Flex-algo (Exclude-any|Include-any|Include-all) Ext Admin Group:", row
        ):
            key = group[1].lower().replace("-", "_") + "_ext_admin_group"
            fields(entry, row, **{key: _hex_words(rows, row)})
        else:
            raise ValueError(f"Invalid Flex algorithm detail: {row}")


def _end_sids(
    entries: dict[str, EndSid], row: str, rows: deque[str], *, adjacency: bool
) -> None:
    match = _END.fullmatch(row)
    if not match or bool(match[1]) != adjacency:
        raise ValueError(f"Invalid End SID: {row}")
    check_key(entries, match[2], row)
    entry = EndSid(behavior=match[3], flavors=match[4])
    if match[5]:
        entry.update(
            b_flag=int(match[5]),
            s_flag=int(match[6]),
            p_flag=int(match[7]),
            algorithm=int(match[8]),
            weight=int(match[9]),
        )
    if rows and rows[0] == "SID Structure:":
        rows.popleft()
        data = rows.popleft() if rows else ""
        if not (structure := _STRUCTURE.fullmatch(data)):
            raise ValueError(f"Invalid SID Structure: {data}")
        entry["sid_structure"] = SidStructureEntry(
            block_length=int(structure[1]),
            node_id_length=int(structure[2]),
            func_length=int(structure[3]),
            args_length=int(structure[4]),
        )
    entries[match[2]] = entry


def _pool(rows: deque[str]) -> dict[str, int]:
    pool: dict[str, int] = {}
    while rows and rows[0].startswith("["):
        row = rows.popleft()
        for pair in row.split(", "):
            if not (match := re.fullmatch(r"\[(\d+)\]:\s+(\d+) kbits/sec", pair)):
                raise ValueError(f"Invalid bandwidth: {row}")
            check_key(pool, match[1], row)
            pool[match[1]] = int(match[2])
    return pool


def _measurement(entry: LinkAttributes, row: str) -> bool:
    if match := re.fullmatch(r"Uni Link Loss (\d+(?:\.\d+)?)%(?: \(([^)]+)\))?", row):
        fields(
            entry,
            row,
            uni_link_loss_percent=float(match[1]),
            uni_link_loss_status=match[2],
        )
        return True
    return read_fields(entry, row, _ATTRIBUTE)


def _application(entry: ApplicationAttributes, row: str, rows: deque[str]) -> None:
    if row == "Appl spec Ext Admin Group:":
        fields(entry, row, ext_admin_group=_hex_words(rows, row))
    elif read_fields(entry, row, _ASLA):
        return
    elif not (
        row.startswith("Appl spec ")
        and _measurement(entry, row.removeprefix("Appl spec "))
    ):
        raise ValueError(f"Invalid ASLA attribute: {row}")


def _link(entry: Link, rows: deque[str]) -> None:
    while rows:
        row = rows.popleft()
        if match := _ADJ.fullmatch(row):
            entries = entry.setdefault("adjacency_sids", {})
            check_key(entries, match[1], row)
            entries[match[1]] = AdjacencySid(
                f_flag=int(match[2]),
                b_flag=int(match[3]),
                v_flag=int(match[4]),
                l_flag=int(match[5]),
                s_flag=int(match[6]),
                p_flag=int(match[7]),
                weight=int(match[8]),
            )
        elif row == "Extended Affinity:":
            fields(entry, row, extended_affinity=_hex_words(rows, row))
        elif row == "Global Pool BW Unreserved:":
            fields(entry, row, global_pool_bw_unreserved_kbps=_pool(rows))
        elif row.startswith("End.X SID:"):
            _end_sids(entry.setdefault("end_x_sids", {}), row, rows, adjacency=True)
        elif match := re.fullmatch(
            r"ASLA: L flag: (\d+), SA-Length (\d+), UDA-Length (\d+)", row
        ):
            fields(
                entry,
                row,
                asla=ApplicationAttributes(
                    l_flag=int(match[1]),
                    sa_length=int(match[2]),
                    uda_length=int(match[3]),
                ),
            )
        elif "asla" in entry:
            _application(entry["asla"], row, rows)
        elif not (_measurement(entry, row) or read_fields(entry, row, _LINK)):
            raise ValueError(f"Invalid link detail: {row}")


def _reachability(entry: Reachability, rows: list[str]) -> None:
    for row in rows:
        if match := _PREFIX_SID.fullmatch(row):
            entries = entry.setdefault("prefix_sids", {})
            check_key(entries, match[2], row)
            entries[match[2]] = sid(match[1], *match.groups()[2:])
        elif match := re.fullmatch(rf"Prefix-attr: {PREFIX_ATTR}", row):
            fields(entry, row, prefix_attr=prefix_attributes(*match.groups()))
        elif match := re.fullmatch(r"Source Router ID: (\S+)", row):
            fields(entry, row, source_router_id=match[1])
        elif match := re.fullmatch(r"Route Admin Tag: (\d+)", row):
            fields(entry, row, route_admin_tag=int(match[1]))
        else:
            raise ValueError(f"Invalid prefix detail: {row}")


def _ipv4_prefix(destination: str, mask: str | None) -> bool:
    if mask is None:
        return bool(re.fullmatch(IPV4_PREFIX, destination))
    return bool(
        re.fullmatch(IPV4_ADDRESS, destination) and re.fullmatch(IPV4_ADDRESS, mask)
    )


def _metric(lsp: VerboseLsp, match: re.Match[str], rows: list[str]) -> None:
    metric, kind, mt, destination, mask = match.groups()
    if kind.startswith("IS") and not mask:
        link = Link(type=kind)
        fields(link, match[0], metric=number(metric), mt=mt)
        _link(link, deque(rows))
        lsp.setdefault("is_neighbors", {}).setdefault(destination, []).append(link)
        return
    entry = Reachability()
    fields(entry, match[0], metric=number(metric), mt=mt, subnet_mask=mask)
    _reachability(entry, rows)
    if kind == "IP" and _ipv4_prefix(destination, mask):
        lsp.setdefault("ip_reachability", {}).setdefault(destination, []).append(entry)
    elif kind == "IPv6" and not mask and re.fullmatch(r"[a-fA-F\d:]+/\d+", destination):
        routes = lsp.setdefault("ipv6_reachability", {})
        check_key(routes, destination, match[0])
        routes[destination] = entry
    else:
        raise ValueError(f"Invalid metric: {match[0]}")


def _single(lsp: VerboseLsp, row: str) -> None:
    if match := re.fullmatch(r"NLPID:\s+(.+)", row):
        fields(lsp, row, nlpid=match[1].split())
    elif match := re.fullmatch(r"IPv6 Address:\s+(\S+)", row):
        lsp.setdefault("ipv6_addresses", []).append(match[1])
    elif match := re.fullmatch(r"Router CAP:\s+(\S+), D:(\d+), S:(\d+)", row):
        fields(
            lsp,
            row,
            router_cap=RouterCapEntry(
                address=match[1], d_flag=int(match[2]), s_flag=int(match[3])
            ),
        )
    elif match := re.fullmatch(
        r"Segment Routing: I:(\d+) V:(\d+), SRGB Base: (\d+) Range: (\d+)", row
    ):
        fields(
            lsp,
            row,
            sr_srgb=Srgb(
                i_flag=int(match[1]),
                v_flag=int(match[2]),
                base=int(match[3]),
                range=int(match[4]),
            ),
        )
    elif match := re.fullmatch(
        r"Segment Routing Local Block: SRLB Base: (\d+) Range: (\d+)", row
    ):
        fields(lsp, row, sr_srlb=SrLocalBlock(base=int(match[1]), range=int(match[2])))
    elif match := re.fullmatch(r"Segment Routing Algorithms: (.+)", row):
        lsp.setdefault("segment_routing_algorithms", []).extend(match[1].split(", "))
    elif not read_fields(lsp, row, _BASIC, strings=("area_address", "hostname")):
        raise ValueError(f"Invalid LSP detail: {row}")


def _tlv(lsp: VerboseLsp, row: str, rows: list[str]) -> None:
    if match := _METRIC.fullmatch(row):
        _metric(lsp, match, rows)
    elif match := FLEX.fullmatch(row):
        _flex(lsp, match, deque(rows))
    elif match := re.fullmatch(
        r"SRv6 Locator: \((\S+)\) (\S+) Metric:(\d+) Algorithm:(\d+)", row
    ):
        locators = lsp.setdefault("srv6_locators", {})
        check_key(locators, match[2], row)
        locator = Locator(mt=match[1], metric=int(match[3]), algorithm=int(match[4]))
        details = deque(rows)
        while details:
            _end_sids(
                locator.setdefault("end_sids", {}),
                details.popleft(),
                details,
                adjacency=False,
            )
        locators[match[2]] = locator
    elif row == "Node-MSD":
        for detail in rows:
            if not read_fields(lsp, detail, _MSD):
                raise ValueError(f"Invalid MSD: {detail}")
    elif match := re.fullmatch(r"Topology:\s+(.+)", row):
        fields(lsp, row, topologies=_topologies([match[1], *rows]))
    elif rows:
        raise ValueError(f"Unexpected LSP detail after {row}: {rows[0]}")
    else:
        _single(lsp, row)


def _topologies(rows: list[str]) -> list[str]:
    for row in rows:
        if not re.fullmatch(r"\S+ \(0x[\da-fA-F]+(?: \S+)?\)", row):
            raise ValueError(f"Invalid topology: {row}")
    return rows


def _lsp(header: re.Match[str], rows: list[str]) -> VerboseLsp:
    entry = VerboseLsp(
        sequence_number=header[3],
        checksum=header[4],
        att=int(header[7]),
        p_bit=int(header[8]),
        ol=int(header[9]),
    )
    if header[2]:
        entry["is_local"] = True
    fields(
        entry,
        header[0],
        holdtime=number(header[5]),
        holdtime_received=number(header[6]),
    )
    if header[10]:
        entry["lsp_index"] = int(header[10])
    if rows:
        for match, details in sections(rows, _TLV):
            _tlv(entry, match[0], details)
    return entry


def _database(
    entries: dict[str, VerboseLsp], header: re.Match[str], rows: list[str]
) -> None:
    if not rows or " ".join(rows[0].split()) != _COLUMNS:
        raise ValueError(f"Missing LSP columns before {rows[:1]}")
    for match, details in sections(rows[1:], _LSP):
        if header[2] and header[2] != match[1]:
            raise ValueError(f"Inconsistent LSP ID: {match[0]}")
        check_key(entries, match[1], match[0])
        entries[match[1]] = _lsp(match, details)


@register(OS.CISCO_IOSXE, "show isis database verbose")
class ShowIsisDatabaseVerboseParser(
    BaseParser[ShowIsisDatabaseVerboseResult, "ShowIsisDatabaseVerboseResultWithNulls"]
):
    """Parser for 'show isis database verbose'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisDatabaseVerboseResult:
        """Parse show isis database verbose output."""
        tags: dict[str, dict[str, dict[str, VerboseLsp]]] = {}
        for tag, block in sections(lines(output), TAG):
            levels = tags.setdefault(tag[1], {})
            for header, rows in sections(block, _LEVEL):
                _database(levels.setdefault(header[1], {}), header, rows)
        return {"tags": tags}
