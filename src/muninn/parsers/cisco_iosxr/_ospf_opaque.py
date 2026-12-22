"""OSPF opaque area traffic engineering and segment routing data."""

import re
from typing import Annotated, Required, TypedDict, cast

from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE, IPV4_PREFIX
from muninn.schema import SchemaDoc

from ._ospf import fields, insert, sections

Priority = Annotated[str, SchemaDoc("Bandwidth priority number.")]
EagIndex = Annotated[str, SchemaDoc("Extended administrative group index.")]
TlvType = Annotated[str, SchemaDoc("TLV or sub-TLV name.")]
PrefixOrLabel = Annotated[str, SchemaDoc("IP prefix or segment routing label.")]
LinkOrTopology = Annotated[str, SchemaDoc("Link ID or OSPF multi-topology ID.")]
DataOrAlgorithm = Annotated[
    str, SchemaDoc("Link data or segment routing algorithm number.")
]


class TeLink(TypedDict, total=False):
    """Traffic engineering link."""

    interface_address: str
    neighbor_address: str
    admin_metric: int
    maximum_bandwidth_bytes_per_second: int
    maximum_reservable_global_bytes_per_second: int
    priority_count: int
    affinity_bit: int
    igp_metric: int
    local_id: int
    remote_id: int
    eag_length: int
    network_type: Required[str]
    priority_bandwidth_bytes_per_second: dict[Priority, int]
    eag: dict[EagIndex, int]


_TELINK = {
    "Interface Address ": rf": (?P<interface_address>{IPV4_ADDRESS})",
    "Neighbor Address ": rf": (?P<neighbor_address>{IPV4_ADDRESS})",
    "Admin Metric ": r": (?P<admin_metric>\d+)",
    "Maximum bandwidth ": r": (?P<maximum_bandwidth_bytes_per_second>\d+)",
    "Maximum reservable bandwidth global:": (
        r"(?P<maximum_reservable_global_bytes_per_second>\d+)"
    ),
    "Number of Priority ": r": (?P<priority_count>\d+)",
    "Affinity Bit ": r": (?P<affinity_bit>\d+)",
    "IGP Metric ": r": (?P<igp_metric>\d+)",
    "Local (Out) Id:": (
        r"(?P<local_id>\d+)"
        r"(?:\s+Remote \(In\) Id: (?P<remote_id>\d+))?"
    ),
    "Extended Administrative Group ": r": Length: (?P<eag_length>\d+)",
}


class Tlv(TypedDict, total=False):
    """Opaque TLV attributes."""

    capability_bits: str
    range_size: int
    label: str
    type: int
    value: int
    address_family: int
    prefix: str
    flags: str
    mtid: int
    algorithm: int
    sid_index: str
    link_type: int
    link_id: str
    link_data: str
    weight: int
    local_interface_id: int
    remote_interface_id: int
    neighbor_address: str
    enterprise_number: int
    hex_value: str
    length: Required[int]
    capabilities: list[str]
    algorithms: list[int]
    sub_tlvs: "TlvTable"


TlvTable = dict[
    TlvType,
    Tlv | dict[PrefixOrLabel, Tlv] | dict[LinkOrTopology, dict[DataOrAlgorithm, Tlv]],
]


_TLV = {
    "All capability bits:": r"(?P<capability_bits>\S+)",
    "Range Size:": r"(?P<range_size>\d+)",
    "Label:": r"(?P<label>.+)",
    "Label ": r": (?P<label>.+)",
    "Type:": r"(?P<type>\d+)(?:, Value (?P<value>\d+))?",
    "AF ": r": (?P<address_family>\d+)",
    "Prefix ": rf": (?P<prefix>{IPV4_PREFIX}|[a-fA-F\d.]*:[a-fA-F\d:.]+/\d{{1,3}})",
    "Flags ": r": (?P<flags>.+)",
    "MTID ": r": (?P<mtid>\d+)",
    "Algo ": r": (?P<algorithm>\d+)",
    "SID Index ": r": (?P<sid_index>\S+)",
    "Link-type ": r": (?P<link_type>\d+)",
    "Link ID ": rf": (?P<link_id>{IPV4_ADDRESS})",
    "Link Data ": rf": (?P<link_data>{IPV4_ADDRESS})",
    "Weight ": r": (?P<weight>\d+)",
    "Local Interface ID:": r"(?P<local_interface_id>\d+)",
    "Remote Interface ID:": r"(?P<remote_interface_id>\d+)",
    "Neighbor Address:": rf"(?P<neighbor_address>{IPV4_ADDRESS})",
    "Enterprise number:": r"(?P<enterprise_number>\d+)",
    "Opaque link info value in Hex:": r"(?P<hex_value>.+)",
}


def _tlv(lines: list[str], length: str) -> Tlv:
    match = re.fullmatch(r"Length:?\s+(\d+)", length.strip())
    if not match:
        raise ValueError(f"Invalid TLV length: {length}")
    entry = fields(
        Tlv,
        lines,
        _TLV,
        identities=(
            "Prefix ",
            "Link ID ",
            "Link Data ",
            "MTID ",
            "Algo ",
            "Label:",
            "Label ",
        ),
    )
    entry["length"] = int(match[1])
    for line in lines:
        if line.endswith(" Capable"):
            entry.setdefault("capabilities", []).append(line)
        elif algorithm := re.match(r"Algorithm:\s*(\d+)(?=$|[\s,;])", line):
            entry.setdefault("algorithms", []).append(int(algorithm[1]))
    return entry


def _store(table: TlvTable, kind: str, entry: Tlv) -> None:
    """Index repeatable TLVs by the identifiers printed in their bodies."""
    if "prefix" in entry:
        prefixes = cast(dict[str, Tlv], table.setdefault(kind, {}))
        insert(prefixes, entry.pop("prefix"), entry)
    elif "link_id" in entry and "link_data" in entry:
        links = cast(dict[str, dict[str, Tlv]], table.setdefault(kind, {}))
        insert(
            links.setdefault(entry.pop("link_id"), {}), entry.pop("link_data"), entry
        )
    elif "mtid" in entry and "algorithm" in entry:
        sids = cast(dict[str, dict[str, Tlv]], table.setdefault(kind, {}))
        insert(
            sids.setdefault(str(entry.pop("mtid")), {}),
            str(entry.pop("algorithm")),
            entry,
        )
    elif kind == "Adj" and "label" in entry:
        labels = cast(dict[str, Tlv], table.setdefault(kind, {}))
        insert(labels, entry.pop("label"), entry)
    else:
        insert(table, kind, entry)


TLV_HEADER = r"[^#:%]+ (?:sub-)?TLV:|Opaque link info:"


def _store_parent(result: TlvTable, kind: str, parent: Tlv) -> None:
    if kind in {"Segment Routing Range", "Segment Routing Local Block"}:
        sid = cast(Tlv, parent.get("sub_tlvs", {}).get("SID", {}))
        if "label" in sid:
            ranges = cast(dict[str, Tlv], result.setdefault(kind, {}))
            insert(ranges, sid.pop("label"), parent)
            return
    _store(result, kind, parent)


def tlvs(lines: list[str]) -> TlvTable:
    """Keep repeated attributes scoped to their enclosing TLV."""
    result: TlvTable = {}
    parent = None
    kind = ""
    for header, body in sections(
        lines,
        TLV_HEADER,
        r"(?:(.+) (sub-)?TLV:(.*)|Opaque link info: Type (\d+) Length: (\d+))",
    ):
        if header[2]:
            if parent and header[1] in {
                "SID",
                "Adj",
                "Local-ID Remote-ID",
                "Remote If Address",
                "Link MSD",
            }:
                _store(
                    parent.setdefault("sub_tlvs", {}), header[1], _tlv(body, header[3])
                )
            continue
        if parent:
            _store_parent(result, kind, parent)
        kind = header[1]
        if header[4]:
            kind = "Opaque link info"
            parent = _tlv(body, f"Length: {header[5]}")
            parent["type"] = int(header[4])
        elif kind in {
            "Extended Link",
            "Extended Prefix",
            "Extended Prefix Range",
            "Router Information",
            "Segment Routing Algorithm",
            "Segment Routing Range",
            "Segment Routing Local Block",
            "Node MSD",
        }:
            parent = _tlv(body, header[3])
        else:
            parent = None
    if parent:
        _store_parent(result, kind, parent)
    return result


def te_links(lines: list[str]) -> dict[str, dict[str, TeLink]]:
    """Group links by link ID and interface address."""
    result: dict[str, dict[str, TeLink]] = {}
    for header, body in sections(
        lines, "Link connected to ", r"Link connected to (.+) network"
    ):
        link = fields(TeLink, body, _TELINK, identities=("Interface Address ",))
        link["network_type"] = header[1]
        ids = [
            line.partition(":")[2].strip()
            for line in body
            if line.startswith("Link ID ")
        ]
        if (
            len(ids) != 1
            or not IPV4_ADDRESS_RE.fullmatch(ids[0])
            or "interface_address" not in link
        ):
            raise ValueError("Missing TE link identity")
        insert(result.setdefault(ids[0], {}), link.pop("interface_address"), link)
        for line in body:
            if line.startswith("Priority "):
                if not re.fullmatch(
                    r"Priority \d+ :\s+\d+(?:\s+Priority \d+ :\s+\d+)*", line
                ):
                    raise ValueError(f"Invalid priorities: {line}")
                for key, value in re.findall(r"Priority (\d+) :\s+(\d+)", line):
                    insert(
                        link.setdefault("priority_bandwidth_bytes_per_second", {}),
                        key,
                        int(value),
                    )
            elif line.startswith("EAG["):
                if not (row := re.fullmatch(r"EAG\[(\d+)\]: (\d+)", line)):
                    raise ValueError(f"Invalid EAG: {line}")
                insert(link.setdefault("eag", {}), row[1], int(row[2]))
    return result
