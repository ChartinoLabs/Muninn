"""Parse IOS-XR show ospfv3 vrf all-inclusive database ext-router."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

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

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._ospfv3_lsa import ROUTER, LsaHeader, read_table
from ._ospfv3_topology import InterfaceId

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3_vrf_all_inclusive_database_ext_router import (  # noqa: E501
        ResultWithNulls,
    )


SubTlvType = Annotated[str, SchemaDoc("Numeric sub-TLV type.")]


class SubTlv(TypedDict):
    """Optical link information from a router link sub-TLV."""

    name: str
    length: NotRequired[int]
    enterprise_number: NotRequired[int]
    optical_info: str


class Link(TypedDict):
    """Router link TLV identified by the local interface ID."""

    type: int
    name: str
    length: NotRequired[int]
    connection: str
    metric: NotRequired[int]
    neighbor_interface_id: NotRequired[int]
    neighbor_router_id: str
    sub_tlv_count: NotRequired[int]
    sub_tlvs: NotRequired[dict[SubTlvType, SubTlv]]


class Lsa(LsaHeader):
    """Extended router LSA and its router links."""

    tlv_count: NotRequired[int]
    links: dict[InterfaceId, Link]


class Database(TypedDict):
    """Area databases by link state ID and advertiser."""

    router_id: str
    areas: dict[AreaId, dict[LinkStateId, dict[AdvertisingRouter, Lsa]]]


class Result(TypedDict):
    """OSPFv3 extended router databases by VRF and process."""

    vrfs: dict[VrfName, dict[OspfProcessId, Database]]


def _sub_tlvs(lines: Lines, link: Link) -> None:
    if count := lines.take(rf"Number of sub-TLVs: {NUMBER}"):
        if count[1].isdecimal():
            link["sub_tlv_count"] = int(count[1])
        link["sub_tlvs"] = {}
        while sub := lines.take(r"Sub-TLV Type: (\d+), (.+)"):
            check_new(link["sub_tlvs"], sub[1], sub[0])
            link["sub_tlvs"][sub[1]] = SubTlv(
                name=sub[2],
                **numbers(
                    length=lines.require(rf"Sub-TLV Length: {NUMBER}")[1],
                    enterprise_number=lines.require(rf"Enterprise number: {NUMBER}")[1],
                ),
                optical_info=lines.require(
                    r"Optical Info: ([\da-fA-F]{2}(?: [\da-fA-F]{2})*)"
                )[1],
            )


def _lsa(lines: Lines, header: LsaHeader) -> Lsa:
    count = lines.require(rf"Number of TLVs: {NUMBER}")
    lsa = Lsa(**header, **numbers(tlv_count=count[1]), links={})
    while tlv := lines.take(r"TLV Type: (\d+), (.+)"):
        length = lines.require(rf"TLV Length: {NUMBER}")
        connection = lines.require(r"Link connected to: (.+)")
        metric = lines.require(rf"Link Metric: {NUMBER}")
        local = lines.require(r"Local Interface ID: (\d+)")
        check_new(lsa["links"], local[1], local[0])
        link = lsa["links"][local[1]] = Link(
            type=int(tlv[1]),
            name=tlv[2],
            connection=connection[1],
            **numbers(
                length=length[1],
                metric=metric[1],
                neighbor_interface_id=lines.require(
                    rf"Neighbor Interface ID: {NUMBER}"
                )[1],
            ),
            neighbor_router_id=lines.require(rf"Neighbor Router ID: ({IPV4_ADDRESS})")[
                1
            ],
        )
        _sub_tlvs(lines, link)
    return lsa


@register(OS.CISCO_IOSXR, "show ospfv3 vrf all-inclusive database ext-router")
class ShowOspfv3VrfAllInclusiveDatabaseExtRouterParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read show ospfv3 vrf all-inclusive database ext-router output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(vrfs={})
        while lines.line:
            header = lines.require(ROUTER)
            processes = result["vrfs"].setdefault(header[3], {})
            check_new(processes, header[2], header[0])
            database = processes[header[2]] = Database(router_id=header[1], areas={})
            while area := lines.take(r"Extended Router Link States \(Area (\S+)\)"):
                check_new(database["areas"], area[1], area[0])
                database["areas"][area[1]] = read_table(lines, _lsa)
            if not database["areas"]:
                raise ValueError(lines.line or "Missing OSPFv3 area")
        if not result["vrfs"]:
            raise ValueError("Missing OSPFv3 database")
        return result
