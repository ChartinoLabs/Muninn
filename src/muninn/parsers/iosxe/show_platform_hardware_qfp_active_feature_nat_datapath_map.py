"""Parse IOS-XE QFP NAT interface maps and mappings."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._nat64 import (
    MISSING,
    NUMBER,
    continuation,
    match_row,
    missing,
)
from muninn.parsers.iosxe._qfp_nat import HEX, VrfId, fields, records
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat_datapath_map import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNatDatapathMapResultWithNulls,
    )


InterfaceHandle = Annotated[str, SchemaDoc("Interface handle in the I/f Map Table.")]
MapAddress = Annotated[str, SchemaDoc("Hexadecimal map pointer.")]
MappingId = Annotated[str, SchemaDoc("NAT mapping ID.")]


class InterfaceMap(TypedDict):
    """Local and global endpoints of an interface map."""

    next: NotRequired[str]
    hash_index: NotRequired[int]
    laddr: str
    lport: NotRequired[int]
    refcnt: NotRequired[int]
    gaddr: str
    gport: NotRequired[int]
    protocol: NotRequired[int | str]
    src_type: NotRequired[int | str]
    flags: NotRequired[str]
    cpmapid: NotRequired[int]


class Mapping(TypedDict):
    """Details from the two lines starting with mapping ID and global port."""

    pool_id: NotRequired[int]
    if_handle: NotRequired[str]
    match_type: NotRequired[int | str]
    source_type: NotRequired[int | str]
    domain: NotRequired[int]
    protocol: NotRequired[int | str]
    local_ip: str
    local_port: NotRequired[int]
    global_ip: str
    global_port: NotRequired[int]
    flags: NotRequired[str]
    refcount: NotRequired[int]
    cp_mapping_id: NotRequired[int]
    next: NotRequired[str]
    hash_index: NotRequired[int]
    vrf_table_id: NotRequired[str]
    rg: NotRequired[int]
    pap_enabled: NotRequired[int | str]
    egress_ifh: NotRequired[str]


class ShowPlatformHardwareQfpActiveFeatureNatDatapathMapResult(TypedDict):
    """Interface and mapping tables, each keyed first by its printed VRF ID."""

    interface_maps: NotRequired[
        dict[VrfId, dict[InterfaceHandle, dict[MapAddress, InterfaceMap]]]
    ]
    edm_maps: NotRequired[int]
    mappings: NotRequired[dict[VrfId, dict[MappingId, Mapping]]]


_INTERFACE = re.compile(
    rf"if_handle (\d+) next (?P<next>{HEX}|{MISSING}) "
    rf"hash_index (?P<hash_index>{NUMBER})"
)
_LOCAL = re.compile(
    rf"laddr (?P<laddr>{IPV4_ADDRESS}) lport (?P<lport>{NUMBER}) "
    rf"map (?P<map>{HEX}) refcnt (?P<refcnt>{NUMBER})"
)
_GLOBAL = re.compile(
    rf"gaddr (?P<gaddr>{IPV4_ADDRESS}) gport (?P<gport>{NUMBER}) "
    rf"proto (?P<protocol>{MISSING}|\S+) vrfid (?P<vrf>{HEX})"
    rf"(?: src_type (?P<src_type>{MISSING}|\S+) flags (?P<flags>{HEX}|{MISSING}) "
    rf"cpmapid (?P<cpmapid>{NUMBER}))?"
)
_MAPPING = re.compile(
    rf"mapping id (\d+) pool_id (?P<pool_id>{NUMBER}) "
    rf"if_handle (?P<if_handle>{HEX}|{MISSING}) "
    rf"match_type (?P<match_type>{MISSING}|\S+) "
    rf"source_type (?P<source_type>{MISSING}|\S+) domain (?P<domain>{NUMBER}) "
    rf"proto (?P<protocol>{MISSING}|\S+) Local IP (?P<local_ip>{IPV4_ADDRESS}), "
    rf"Local Port (?P<local_port>{NUMBER}) Global IP (?P<global_ip>{IPV4_ADDRESS})"
)
_DETAIL = re.compile(
    rf"Global Port (?P<global_port>{NUMBER}) Flags (?P<flags>{HEX}|{MISSING}) "
    rf"refcount (?P<refcount>{NUMBER}) cp_mapping_id (?P<cp_mapping_id>{NUMBER}) "
    rf"next (?P<next>{HEX}|{MISSING}) hashidx (?P<hash_index>{NUMBER}) "
    rf"vrfid (?P<vrf>\d+) vrf_tableid (?P<vrf_table_id>{HEX}|{MISSING}) "
    rf"rg (?P<rg>{NUMBER}) pap_enabled (?P<pap_enabled>{MISSING}|\S+) "
    rf"egress_ifh (?P<egress_ifh>{HEX}|{MISSING})"
)


def _interfaces(lines: Iterator[str]) -> dict[str, dict[str, dict[str, InterfaceMap]]]:
    vrfs: dict[str, dict[str, dict[str, InterfaceMap]]] = {}
    for line in lines:
        if line == "I/f Map Table End":
            return vrfs
        header = match_row(_INTERFACE, line)
        local = continuation(lines, line, _LOCAL)
        external = continuation(lines, line, _GLOBAL)
        entry = fields(header) | fields(local, exclude=("map",))
        entry.update(fields(external, exclude=("vrf",)))
        handles = vrfs.setdefault(external["vrf"], {})
        add(
            handles.setdefault(header[1], {}),
            local["map"],
            cast(InterfaceMap, entry),
            local[0],
        )
    raise ValueError("Missing I/f Map Table End")


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature nat datapath map")
class ShowPlatformHardwareQfpActiveFeatureNatDatapathMapParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNatDatapathMapResult,
        "ShowPlatformHardwareQfpActiveFeatureNatDatapathMapResultWithNulls",
    ]
):
    """Parse QFP NAT interface maps and mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNatDatapathMapResult:
        """Read the bounded interface table and the following mapping records."""
        lines = records(output, "src_type ")
        result: dict = {}
        for line in lines:
            if line == "I/f Map Table":
                add(result, "interface_maps", _interfaces(lines), line)
            elif count := re.fullmatch(rf"edm maps ({NUMBER})", line):
                if not missing(count[1]):
                    add(result, "edm_maps", int(count[1]), line)
            else:
                header = match_row(_MAPPING, line)
                detail = continuation(lines, line, _DETAIL)
                entries = result.setdefault("mappings", {}).setdefault(
                    detail["vrf"], {}
                )
                add(
                    entries,
                    header[1],
                    fields(header) | fields(detail, exclude=("vrf",)),
                    line,
                )
        if not result:
            raise ValueError("Missing NAT maps")
        return cast(ShowPlatformHardwareQfpActiveFeatureNatDatapathMapResult, result)
