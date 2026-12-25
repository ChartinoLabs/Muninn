"""Parse IOS-XR OSPFv3 prefix databases with and without VRF headings."""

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

from ._cli_lines import check_new, placeholder
from ._igp_lines import NUMBER, Lines, numbers
from ._mpls import IPV6_ADDRESS
from ._ospfv3_lsa import ROUTER, LsaHeader, read_table

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3_vrf_all_inclusive_database_prefix import (
        ResultWithNulls,
    )


PrefixAddress = Annotated[str, SchemaDoc("IPv6 prefix address without the length.")]
PrefixLength = Annotated[str, SchemaDoc("IPv6 prefix length in bits.")]


class PrefixEntry(TypedDict):
    """Metric, priority and options of an advertised prefix."""

    metric: NotRequired[int]
    priority: NotRequired[str]
    options: NotRequired[str]


class Lsa(LsaHeader):
    """Intra-area prefixes and their referenced LSA."""

    reference_ls_type: str
    reference_ls_id: str
    reference_advertising_router: str
    prefix_count: int
    prefixes: dict[PrefixAddress, dict[PrefixLength, PrefixEntry]]


def _lsa(lines: Lines, header: LsaHeader) -> Lsa:
    lsa = Lsa(
        **header,
        reference_ls_type=lines.require(r"Referenced LSA Type:\s+(\S+)")[1],
        reference_ls_id=lines.require(r"Referenced Link State ID:\s+(\d+)")[1],
        reference_advertising_router=lines.require(
            rf"Referenced Advertising Router:\s+({IPV4_ADDRESS})"
        )[1],
        prefix_count=int(lines.require(r"Number of Prefixes:\s+(\d+)")[1]),
        prefixes={},
    )
    while address := lines.take(rf"Prefix Address:\s+({IPV6_ADDRESS})"):
        m = lines.require(
            r"Prefix Length:\s+(\d+), Options:\s*([^,]*), "
            rf"Metric:\s+{NUMBER}, Priority:\s+(.+)"
        )
        lengths = lsa["prefixes"].setdefault(address[1], {})
        check_new(lengths, m[1], m[0])
        entry = PrefixEntry(**numbers(metric=m[3]))
        if not placeholder(m[4]):
            entry["priority"] = m[4]
        options = m[2].strip()
        if options and not placeholder(options):
            entry["options"] = options
        lengths[m[1]] = entry
    return lsa


class Database(TypedDict):
    """Area databases by link state ID and advertiser."""

    router_id: str
    areas: dict[AreaId, dict[LinkStateId, dict[AdvertisingRouter, Lsa]]]


class Result(TypedDict, total=False):
    """OSPFv3 prefix databases by process, grouped by VRF when printed."""

    processes: dict[OspfProcessId, Database]
    vrfs: dict[VrfName, dict[OspfProcessId, Database]]


@register(
    OS.CISCO_IOSXR,
    rf"show ospfv3 database prefix adv-router (?P<router_id>{IPV4_ADDRESS})",
    doc_template="show ospfv3 database prefix adv-router <router-id>",
)
@register(OS.CISCO_IOSXR, "show ospfv3 vrf all-inclusive database prefix")
class ShowOspfv3VrfAllInclusiveDatabasePrefixParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read intra-area prefix LSAs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result()
        while lines.line:
            if header := lines.take(ROUTER):
                processes = result.setdefault("vrfs", {}).setdefault(header[3], {})
            else:
                header = lines.require(
                    rf"OSPFv3 Router with ID \(({IPV4_ADDRESS})\) \(Process ID (\S+)\)"
                )
                processes = result.setdefault("processes", {})
            check_new(processes, header[2], header[0])
            database = processes[header[2]] = Database(router_id=header[1], areas={})
            while area := lines.take(r"Intra Area Prefix Link States \(Area (\S+)\)"):
                check_new(database["areas"], area[1], area[0])
                database["areas"][area[1]] = read_table(lines, _lsa)
            if not database["areas"]:
                raise ValueError(lines.line or "Missing OSPFv3 area")
        if not result:
            raise ValueError("Missing OSPFv3 database")
        return result
