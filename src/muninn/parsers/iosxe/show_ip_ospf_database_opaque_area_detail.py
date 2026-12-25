"""Parse IOS-XE show ip ospf database opaque-area self-originate output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, labeled_field, reported
from muninn.parsers.iosxe._ospf import NUMBER, processes
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AdvertisingRouter,
    AreaId,
    LinkStateId,
    OspfProcessId,
    SchemaDoc,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_database_opaque_area_detail import (
        ShowIpOspfDatabaseOpaqueAreaDetailResultWithNulls,
    )


SectionType = Annotated[str, SchemaDoc("Opaque LSA type from the section heading.")]
LinkId = Annotated[str, SchemaDoc("Traffic engineering link ID.")]
TlvType = Annotated[str, SchemaDoc("Type name at this TLV level.")]
Algorithm = Annotated[str, SchemaDoc("Prefix SID algorithm.")]
Label = Annotated[str, SchemaDoc("Adjacency SID label.")]


class LinkEntry(TypedDict, total=False):
    """Traffic engineering link and its unidirectional delay measurements."""

    type: str
    neighbor_address: str
    interface_address: str
    admin_metric: int
    maximum_bandwidth: int
    affinity_bit: str
    local_interface_id: int
    remote_interface_id: int
    igp_metric: int
    extended_affinity: str
    unidir_link_avg_delay: int
    avg_delay_anomalous: bool | str
    unidir_link_min_delay: int
    unidir_link_max_delay: int
    min_max_delay_anomalous: bool | str
    unidir_link_delay_variance: int


class Attribute(TypedDict, total=False):
    """An application-specific link attribute sub-sub-TLV."""

    length: int
    delay_us: int
    delay_minimum_us: int
    delay_maximum_us: int
    delay_variance_us: int
    anomalous: bool | str
    ag_value: str
    eag_value: str
    te_metric: int


class SidEntry(TypedDict, total=False):
    """An individual prefix or adjacency SID sub-TLV."""

    length: int
    flags: str
    mtid: int
    sid: int
    weight: int


class SubTlv(TypedDict, total=False):
    """Sub-TLV data grouped by type, then algorithm or label for repeated SIDs."""

    length: int
    label: int
    prefix_sids: dict[Algorithm, SidEntry]
    adjacency_sids: dict[Label, SidEntry]
    remote_interface_address: str
    local_interface_id: int
    remote_interface_id: int
    sabm_length: int
    udabm_length: int
    standard_app_id: str
    sabm_value: str
    sub_sub_tlvs: dict[TlvType, Attribute]


class Tlv(TypedDict, total=False):
    """Router information, segment routing, prefix, or link TLV."""

    length: int
    capabilities: list[str]
    algorithms: list[str]
    range_size: int
    sub_type: str
    value: int
    prefix: str
    af: int
    route_type: str
    flags: str
    link_connected_to: str
    neighboring_router_id: str
    designated_router_address: str
    interface_ip_address: str
    sub_tlvs: dict[TlvType, SubTlv]


class OpaqueLsa(TypedDict):
    """One detailed opaque area LSA, including optional TE or TLV data."""

    ls_age: NotRequired[int | str]
    options: NotRequired[str]
    ls_type: NotRequired[str]
    opaque_type: NotRequired[int]
    opaque_type_name: NotRequired[str]
    opaque_id: NotRequired[int]
    ls_seq_number: NotRequired[str]
    checksum: NotRequired[str]
    length: NotRequired[int]
    fragment_number: NotRequired[int]
    mpls_te_router_id: NotRequired[str]
    num_links: NotRequired[int]
    links: NotRequired[dict[LinkId, LinkEntry]]
    tlvs: NotRequired[dict[TlvType, Tlv]]


class AreaEntry(TypedDict):
    """LSAs by link state ID and advertising router."""

    lsas: dict[LinkStateId, dict[AdvertisingRouter, OpaqueLsa]]


class OpaqueTypeSection(TypedDict):
    """OSPF areas in one section."""

    areas: dict[AreaId, AreaEntry]


class ProcessEntry(TypedDict):
    """One process, including processes with no matching sections."""

    router_id: str
    sections: NotRequired[dict[SectionType, OpaqueTypeSection]]


class ShowIpOspfDatabaseOpaqueAreaDetailResult(TypedDict):
    """Detailed opaque area LSAs by OSPF process."""

    processes: dict[OspfProcessId, ProcessEntry]


_AREA = r"(.+?) Link States\s+\(Area (\S+)\)"
_LSA = r"LS age:\s*(\S+)"
_HEADER = {
    "LS Type": "ls_type",
    "Link State ID": "link_state_id",
    "Opaque ID": "opaque_id",
    "Advertising Router": "advertising_router",
    "LS Seq Number": "ls_seq_number",
    "Checksum": "checksum",
    "Length": "length",
    "Fragment number": "fragment_number",
    "MPLS TE router ID": "mpls_te_router_id",
    "Number of Links": "num_links",
}
_LINK = {
    "Link ID": "link_id",
    "Neighbor Address": "neighbor_address",
    "Interface Address": "interface_address",
    "Admin Metric": "admin_metric",
    "Maximum bandwidth": "maximum_bandwidth",
    "Affinity Bit": "affinity_bit",
    "Local Interface ID": "local_interface_id",
    "Remote Interface ID": "remote_interface_id",
    "IGP Metric": "igp_metric",
    "Extended Affinity": "extended_affinity",
    "Unidir Link Delay Variance": "unidir_link_delay_variance",
}
_TLV = {
    "Length": "length",
    "Range Size": "range_size",
    "Prefix": "prefix",
    "AF": "af",
    "Route-type": "route_type",
    "Flags": "flags",
    "Link connected to": "link_connected_to",
    "(Link ID) Neighboring Router ID": "neighboring_router_id",
    "(Link ID) Designated Router address": "designated_router_address",
    "(Link Data) Interface IP address": "interface_ip_address",
}
_SUB = {
    "Length": "length",
    "Label": "label",
    "Flags": "flags",
    "MTID": "mtid",
    "Algo": "algo",
    "SID": "sid",
    "Weight": "weight",
    "Remote Interface Address": "remote_interface_address",
    "Local Interface ID": "local_interface_id",
    "Remote Interface ID": "remote_interface_id",
    "SABM Length": "sabm_length",
    "UDABM Length": "udabm_length",
    "Standard App ID": "standard_app_id",
    "SABM Value": "sabm_value",
}
_ATTRIBUTE = {
    "Length": "length",
    "AG Value": "ag_value",
    "EAG Value": "eag_value",
    "TE Metric": "te_metric",
}
_NUMBERS = {
    "length",
    "opaque_id",
    "fragment_number",
    "num_links",
    "admin_metric",
    "maximum_bandwidth",
    "local_interface_id",
    "remote_interface_id",
    "igp_metric",
    "unidir_link_delay_variance",
    "range_size",
    "af",
    "label",
    "mtid",
    "sid",
    "weight",
    "sabm_length",
    "udabm_length",
    "te_metric",
}
_DELAYS = (
    re.compile(
        rf"Unidir Link Avg Delay\s*:\s*(?P<unidir_link_avg_delay>{NUMBER}), "
        r"Anomalous\s*:\s*(?P<avg_delay_anomalous>\S+)"
    ),
    re.compile(
        rf"Unidir Link Min Delay\s*:\s*(?P<unidir_link_min_delay>{NUMBER}), "
        rf"Unidir Link Max Delay\s*:\s*(?P<unidir_link_max_delay>{NUMBER}), "
        r"Anomalous\s*:\s*(?P<min_max_delay_anomalous>\S+)"
    ),
)
_ATTRIBUTES = (
    re.compile(rf"Delay: (?P<delay_us>{NUMBER}) usec, Anomalous: (?P<anomalous>\S+)"),
    re.compile(
        rf"Delay Minimum: (?P<delay_minimum_us>{NUMBER}) usec, "
        rf"Maximum: (?P<delay_maximum_us>{NUMBER}) usec, Anomalous: (?P<anomalous>\S+)"
    ),
    re.compile(rf"Delay Variance: (?P<delay_variance_us>{NUMBER}) usec"),
)


def _measurements(
    lines: list[str], labels: dict[str, str], patterns: tuple[re.Pattern[str], ...]
) -> dict:
    entry: dict = {}
    for line in lines:
        for pattern in patterns:
            if match := pattern.fullmatch(line):
                for key, value in match.groupdict().items():
                    if not reported(value):
                        continue
                    if key.endswith("anomalous"):
                        add(
                            entry,
                            key,
                            {"yes": True, "no": False}.get(value.lower(), value),
                            line,
                        )
                    else:
                        add(entry, key, int(value), line)
                break
        else:
            labeled_field(entry, line, labels, _NUMBERS)
    return entry


def _split(lines: list[str], prefix: str) -> tuple[list[str], list[str]]:
    for i, line in enumerate(lines):
        if line.startswith(prefix):
            return lines[:i], lines[i:]
    return lines, []


def _sub_tlvs(lines: list[str]) -> dict:
    entries: dict = {}
    for header, body in blocks(lines, r"Sub-TLV Type:\s*(.+)"):
        fields, attributes = _split(body, "Sub-Sub-TLV Type:")
        entry: dict = {}
        for line in fields:
            labeled_field(entry, line, _SUB, _NUMBERS)
        for sub, rows in blocks(attributes, r"Sub-Sub-TLV Type:\s*(.+)"):
            values = _measurements(rows, _ATTRIBUTE, _ATTRIBUTES)
            add(entry.setdefault("sub_sub_tlvs", {}), sub[1], values, sub[0])
        if "algo" in entry:
            by_algo = entries.setdefault(header[1], {}).setdefault("prefix_sids", {})
            add(by_algo, entry.pop("algo"), entry, header[0])
        elif "label" in entry and (
            header[1] == "Adj SID" or "weight" in entry or "mtid" in entry
        ):
            by_label = entries.setdefault(header[1], {}).setdefault(
                "adjacency_sids", {}
            )
            add(by_label, str(entry.pop("label")), entry, header[0])
        elif not entry or {"sid", "weight", "mtid", "flags"} & entry.keys():
            raise ValueError(f"Incomplete sub-TLV: {header[0]} {body}")
        else:
            add(entries, header[1], entry, header[0])
    return entries


def _tlv(lines: list[str]) -> dict:
    fields, subs = _split(lines, "Sub-TLV Type:")
    entry: dict = {}
    for line in fields:
        if line == "Capabilities:":
            add(entry, "capabilities", [], line)
        elif "capabilities" in entry and re.fullmatch(
            r"[A-Z][\w-]*(?: [\w-]+)* (?:Helper|Support)", line
        ):
            entry["capabilities"].append(line)
        elif line.startswith("Algorithm: "):
            algorithm = line.removeprefix("Algorithm: ")
            if reported(algorithm):
                entry.setdefault("algorithms", []).append(algorithm)
        elif match := re.fullmatch(rf"Sub-type: (.+), Value: ({NUMBER})", line):
            add(entry, "sub_type", match[1], line)
            if reported(match[2]):
                add(entry, "value", int(match[2]), line)
        else:
            labeled_field(entry, line, _TLV, _NUMBERS)
    if subs:
        entry["sub_tlvs"] = _sub_tlvs(subs)
    return entry


def _header_field(entry: dict, line: str) -> None:
    if match := re.fullmatch(r"Opaque Type: (\d+) \((.+)\)", line):
        add(entry, "opaque_type", int(match[1]), line)
        add(entry, "opaque_type_name", match[2], line)
    elif match := re.fullmatch(r"Options: \((.+)\)", line):
        if reported(match[1]):
            add(entry, "options", match[1], line)
    else:
        labeled_field(entry, line, _HEADER, _NUMBERS)


def _parse_lsa(header: re.Match[str], lines: list[str]) -> tuple[str, str, OpaqueLsa]:
    age = header[1]
    entry: dict = {}
    if reported(age):
        entry["ls_age"] = int(age) if age.isdecimal() else age
    fields, tlvs = _split(lines, "TLV Type:")
    fields, links = _split(fields, "Link connected to ")
    for line in fields:
        _header_field(entry, line)
    for link, body in blocks(links, r"Link connected to (.+)"):
        body, trailer = _split(body, "Number of Links")
        for line in trailer:
            _header_field(entry, line)
        data = _measurements(body, _LINK, _DELAYS)
        if "link_id" not in data:
            raise ValueError(f"Missing link ID: {link[0]}")
        data["type"] = link[1]
        add(entry.setdefault("links", {}), data.pop("link_id"), data, link[0])
    if entry.get("num_links") == 0:
        entry.setdefault("links", {})
    for tlv, body in blocks(tlvs, r"TLV Type:\s*(.+)"):
        add(entry.setdefault("tlvs", {}), tlv[1], _tlv(body), tlv[0])
    if "link_state_id" not in entry or "advertising_router" not in entry:
        raise ValueError(f"Missing LSA identifiers: {lines}")
    return (
        entry.pop("link_state_id"),
        entry.pop("advertising_router"),
        cast(OpaqueLsa, entry),
    )


def _process(router_id: str, lines: list[str]) -> ProcessEntry:
    process = ProcessEntry(router_id=router_id)
    for heading, body in blocks(lines, _AREA):
        sections = process.setdefault("sections", {})
        areas = sections.setdefault(heading[1], {"areas": {}})["areas"]
        lsas = areas.setdefault(heading[2], {"lsas": {}})["lsas"]
        for header, rows in blocks(body, _LSA):
            link_id, router, entry = _parse_lsa(header, rows)
            add(lsas.setdefault(link_id, {}), router, entry, f"{link_id} from {router}")
    return process


@register(
    OS.CISCO_IOSXE,
    rf"show ip ospf database opaque-area adv-router (?P<address>{IPV4_ADDRESS})",
    doc_template="show ip ospf database opaque-area adv-router <address>",
)
@register(
    OS.CISCO_IOSXE,
    "show ip ospf database opaque-area type traffic-engineering self-originate",
)
@register(OS.CISCO_IOSXE, "show ip ospf database opaque-area self-originate")
class ShowIpOspfDatabaseOpaqueAreaDetailParser(
    BaseParser[
        ShowIpOspfDatabaseOpaqueAreaDetailResult,
        "ShowIpOspfDatabaseOpaqueAreaDetailResultWithNulls",
    ]
):
    """Parse show ip ospf database opaque-area self-originate."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseOpaqueAreaDetailResult:
        """Read the reported ip ospf database opaque-area self-originate data."""
        return ShowIpOspfDatabaseOpaqueAreaDetailResult(
            processes={
                pid: _process(router, body) for pid, router, body in processes(output)
            }
        )
