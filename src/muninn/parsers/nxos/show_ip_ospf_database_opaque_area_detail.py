"""Parse 'show ip ospf database opaque-area detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AdvertisingRouter,
    AreaId,
    LinkStateId,
    OspfProcessId,
    SchemaDoc,
    VrfName,
)
from muninn.tags import ParserTag

from ._ospf_database import PROCESS, Lsa, lsas
from ._routing import MISSING, blocks, fields, insert, lines_of, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_database_opaque_area_detail import (
        ShowIpOspfDatabaseOpaqueAreaDetailResultWithNulls,
    )


LinkId = Annotated[str, SchemaDoc("Traffic engineering link ID.")]
LinkAddress = Annotated[str, SchemaDoc("Interface address of the advertised link.")]
Priority = Annotated[str, SchemaDoc("Bandwidth priority number.")]
SubTlvType = Annotated[str, SchemaDoc("Unknown sub-TLV type number.")]


class SubTlv(TypedDict):
    """Declared length and hexadecimal bytes of an unknown sub-TLV."""

    length: NotRequired[int]
    value: str


class PriorityEntry(TypedDict):
    """Value printed for one traffic engineering priority."""

    value: NotRequired[int]


class TeLink(TypedDict):
    """Traffic engineering attributes of an advertised link."""

    connected_to: str
    admin_metric: NotRequired[int]
    maximum_bandwidth: NotRequired[int]
    maximum_reservable_bandwidth: NotRequired[int]
    priority_count: NotRequired[int]
    priorities: NotRequired[dict[Priority, PriorityEntry]]
    affinity_bit: NotRequired[str]
    unknown_sub_tlvs: NotRequired[dict[SubTlvType, SubTlv]]


class OpaqueLsa(Lsa, total=False):
    """Opaque identifiers, fragment, router ID, and TE links."""

    opaque_type: str
    opaque_id: str
    fragment_number: int
    mpls_te_router_id: str
    link_count: int
    links: dict[LinkId, dict[LinkAddress, TeLink]]


class AreaEntry(TypedDict):
    """Opaque Area link states for one area."""

    opaque_area: dict[LinkStateId, dict[AdvertisingRouter, OpaqueLsa]]


class ProcessEntry(TypedDict):
    """Router ID and area databases."""

    router_id: str
    areas: NotRequired[dict[AreaId, AreaEntry]]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, ProcessEntry]


class ShowIpOspfDatabaseOpaqueAreaDetailResult(TypedDict):
    """Opaque Area LSAs by VRF and process."""

    vrfs: dict[VrfName, VrfEntry]


_AREA = re.compile(r"Opaque Area Link States \(Area (\S+)\)")
_OPAQUE = (r"Opaque Type: (?P<opaque_type>\S+)", r"Opaque ID: (?P<opaque_id>\S+)")
_DETAILS = (
    r"Fragment number: (?P<fragment_number>\S+)",
    rf"MPLS TE router ID : (?P<mpls_te_router_id>{IPV4_ADDRESS}|{MISSING})",
    r"Number of Links : (?P<link_count>\S+)",
)
_LINK = re.compile(r"Link connected to (.+)")
_LINK_ID = re.compile(rf"(?:Link-ID :\s+)?Link ID : ({IPV4_ADDRESS})")
_ADDRESS = re.compile(
    rf"(?:Interface Address :\s+)?Interface Address : ({IPV4_ADDRESS})"
)
_ATTRIBUTES = (
    r"Admin Metric : (?P<admin_metric>\S+)",
    r"Maximum Bandwidth : (?P<maximum_bandwidth>\S+)",
    r"Maximum reservable bandwidth : (?P<maximum_reservable_bandwidth>\S+)",
    r"Number of Priority : (?P<priority_count>\S+)",
    r"Affinity Bit : (?P<affinity_bit>\S+)",
)
_PRIORITY = re.compile(rf"Priority (\d+) : (\d+|{MISSING})")
_TLV = re.compile(
    rf"Unknown Sub-TLV\s+:\s+Type = (\d+), Length = (\d+|{MISSING}) "
    r"Value = ([\da-fA-F ]+)"
)


def _sub_tlvs(rows: list[str]) -> dict[str, SubTlv]:
    result: dict[str, SubTlv] = {}
    for header, tail in blocks(rows, _TLV):
        # A line break can bisect one byte. Restore byte boundaries first.
        data = "".join(" ".join([header[3], *tail]).split())
        if not re.fullmatch(r"(?:[\da-fA-F]{2})+", data):
            raise ValueError(f"Invalid sub-TLV bytes: {header[0]} {tail}")
        tlv: SubTlv = {
            "value": " ".join(data[i : i + 2] for i in range(0, len(data), 2))
        }
        if present(header[2]):
            tlv["length"] = int(header[2])
            if len(data) != tlv["length"] * 2:
                raise ValueError(f"Invalid sub-TLV length: {header[0]} {tail}")
        insert(result, header[1], tlv, header[0])
    return result


def _attributes(rows: list[str], link: TeLink) -> None:
    scalars = []
    for index, row in enumerate(rows):
        if _TLV.fullmatch(row):
            link["unknown_sub_tlvs"] = _sub_tlvs(rows[index:])
            break
        if not row.startswith("Priority "):
            scalars.append(row)
            continue
        for item in re.split(r"\s+(?=Priority )", row):
            if not (match := _PRIORITY.fullmatch(item)):
                raise ValueError(f"Invalid priority: {row}")
            priority: PriorityEntry = {}
            if present(match[2]):
                priority["value"] = int(match[2])
            insert(link.setdefault("priorities", {}), match[1], priority, row)
    values = fields(
        scalars,
        _ATTRIBUTES,
        admin_metric=int,
        maximum_bandwidth=int,
        maximum_reservable_bandwidth=int,
        priority_count=int,
    )
    cast(dict[str, object], link).update(values)


def _links(lsa: OpaqueLsa, rows: list[str]) -> None:
    for header, body in blocks(rows, _LINK):
        if (
            len(body) < 2
            or not (link_id := _LINK_ID.fullmatch(body[0]))
            or not (address := _ADDRESS.fullmatch(body[1]))
        ):
            raise ValueError(f"Missing TE link identifiers: {header[0]} {body[:2]}")
        link: TeLink = {"connected_to": header[1]}
        _attributes(body[2:], link)
        links = lsa.setdefault("links", {}).setdefault(link_id[1], {})
        insert(links, address[1], link, body[1])


def _opaque(entry: dict[str, object], rows: list[str]) -> OpaqueLsa:
    start = next((i for i, row in enumerate(rows) if _LINK.fullmatch(row)), len(rows))
    end = next(
        (i for i in range(start, len(rows)) if rows[i].startswith("Number of Links")),
        len(rows),
    )
    entry.update(
        fields(rows[:start] + rows[end:], _DETAILS, fragment_number=int, link_count=int)
    )
    lsa = cast(OpaqueLsa, entry)
    if start < end:
        _links(lsa, rows[start:end])
    elif lsa.get("link_count") == 0:
        lsa["links"] = {}
    return lsa


@register(
    OS.CISCO_NXOS,
    r"show ip ospf database opaque-area detail vrf (?P<vrf>[^|\s]+)",
    doc_template="show ip ospf database opaque-area detail vrf <vrf>",
)
class ShowIpOspfDatabaseOpaqueAreaDetailParser(
    BaseParser[
        ShowIpOspfDatabaseOpaqueAreaDetailResult,
        "ShowIpOspfDatabaseOpaqueAreaDetailResultWithNulls",
    ]
):
    """Parse 'show ip ospf database opaque-area detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseOpaqueAreaDetailResult:
        """Parse 'show ip ospf database opaque-area detail' output."""
        rows = lines_of(output)
        if rows and re.fullmatch(
            r"\+\+\+ \S+: executing command 'show ip ospf database "
            r"opaque-area detail vrf all' \+\+\+",
            rows[0],
        ):
            rows = lines_of("\n".join(rows[1:]))
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in blocks(rows, PROCESS):
            router, process, vrf = header.groups()
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            entry: ProcessEntry = {"router_id": router}
            insert(processes, process, entry, header[0])
            if lines:
                for area, body in blocks(lines, _AREA):
                    database = lsas(body, _opaque, extra_header=_OPAQUE)
                    insert(
                        entry.setdefault("areas", {}),
                        area[1],
                        {"opaque_area": database},
                        area[0],
                    )
        return {"vrfs": vrfs}
