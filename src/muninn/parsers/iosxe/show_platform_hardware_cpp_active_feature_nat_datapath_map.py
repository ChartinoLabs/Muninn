"""Parse IOS-XE show platform hardware cpp active feature nat datapath map output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fields import add, cli_lines, counter_value, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_cpp_active_feature_nat_datapath_map import (  # noqa: E501
        ShowPlatformHardwareCppActiveFeatureNatDatapathMapResultWithNulls,
    )


VrfId = Annotated[str, SchemaDoc("Numeric VRF ID.")]
MappingId = Annotated[str, SchemaDoc("NAT mapping ID.")]


class Mapping(TypedDict, total=False):
    """Datapath mapping parameters and references."""

    pool_id: str
    if_handle: str
    match_type: str
    source_type: str
    domain: str
    proto: str
    local_ip: str
    local_port: int
    global_ip: str
    global_port: int
    flags: str
    refcount: int
    cp_mapping_id: str
    next: str
    hash_index: int
    vrf_table_id: str
    rg: str
    pap_enabled: int
    egress_ifh: str


class Vrf(TypedDict):
    """Datapath mappings for a VRF."""

    mappings: dict[MappingId, Mapping]


class ShowPlatformHardwareCppActiveFeatureNatDatapathMapResult(TypedDict, total=False):
    """Interface map table, EDM count, and mappings by VRF."""

    interface_maps: dict[InterfaceName, str]
    edm_maps: int
    vrfs: dict[VrfId, Vrf]


_MAPPING = re.compile(
    r"mapping id (?P<id>\d+) pool_id (?P<pool_id>\S+) if_handle (?P<if_handle>\S+) "
    r"match_type (?P<match_type>\S+) source_type (?P<source_type>\S+) "
    r"domain (?P<domain>\S+) proto (?P<proto>\S+) "
    rf"Local IP (?P<local_ip>{IPV4_ADDRESS}|{PLACEHOLDER}), "
    rf"Local Port (?P<local_port>{NUMBER}) "
    rf"Global IP (?P<global_ip>{IPV4_ADDRESS}|{PLACEHOLDER}) "
    rf"Global Port (?P<global_port>{NUMBER}) "
    rf"Flags (?P<flags>\S+) refcount (?P<refcount>{NUMBER}) "
    r"cp_mapping_id (?P<cp_mapping_id>\S+) next (?P<next>\S+) "
    rf"hashidx (?P<hash_index>{NUMBER}) vrfid (?P<vrf_id>\d+) "
    r"vrf_tableid (?P<vrf_table_id>\S+) rg (?P<rg>\S+) "
    rf"pap_enabled (?P<pap_enabled>{NUMBER}) "
    r"egress_ifh (?P<egress_ifh>\S+)"
)
_INTEGERS = {"local_port", "global_port", "refcount", "hash_index", "pap_enabled"}


def _records(lines: list[str]) -> list[str]:
    records: list[str] = []
    for raw in lines:
        line = " ".join(raw.split())
        if (
            records
            and records[-1].startswith("mapping id ")
            and not line.startswith(("mapping id ", "edm maps "))
        ):
            records[-1] += " " + line
        else:
            records.append(line)
    return records


def _mapping(vrfs: dict[str, Vrf], line: str) -> None:
    match = _MAPPING.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid NAT mapping: {line}")
    fields = match.groupdict()
    vrf = vrfs.setdefault(fields.pop("vrf_id"), Vrf(mappings={}))
    key = fields.pop("id")
    entry = {
        k: int(v) if k in _INTEGERS else v
        for k, v in fields.items()
        if not is_placeholder(v)
    }
    add(vrf["mappings"], key, cast(Mapping, entry), line)


@register(OS.CISCO_IOSXE, "show platform hardware cpp active feature nat datapath map")
class ShowPlatformHardwareCppActiveFeatureNatDatapathMapParser(
    BaseParser[
        ShowPlatformHardwareCppActiveFeatureNatDatapathMapResult,
        "ShowPlatformHardwareCppActiveFeatureNatDatapathMapResultWithNulls",
    ]
):
    """Parse show platform hardware cpp active feature nat datapath map."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareCppActiveFeatureNatDatapathMapResult:
        """Extract the reported values."""
        lines = cli_lines(output)
        result = ShowPlatformHardwareCppActiveFeatureNatDatapathMapResult()
        if lines and lines[0] == "I/f Map Table":
            if lines[1:2] != ["I/f Map Table End"]:
                raise ValueError(f"Invalid interface map: {lines[1:2] or lines}")
            result["interface_maps"] = {}
            lines = lines[2:]
        for line in _records(lines):
            if match := re.fullmatch(r"edm maps (.+)", line):
                if "edm_maps" in result:
                    raise ValueError(f"Duplicate EDM count: {line}")
                if (count := counter_value(match[1], line)) is not None:
                    result["edm_maps"] = count
            else:
                _mapping(result.setdefault("vrfs", {}), line)
        if not result:
            raise ValueError("Missing NAT map data")
        return result
