"""Parse IOS-XE static forwarding processor NAT mappings."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._fields import add
from ._platform_nat_fp import (
    MAPPING,
    MappingFields,
    MappingId,
    config_blocks,
    config_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_nat_fp_active_mapping_static import (
        ShowPlatformSoftwareNatFpActiveMappingStaticResultWithNulls,
    )


class StaticMapping(MappingFields, total=False):
    """Static translation endpoints and mapping settings."""

    vrf_id: int
    table_id: int
    protocol: str
    local_address: str
    local_port: int
    global_address: str
    global_port: int
    network_mask: str
    ig_is_interface_address: str


class VrfMappings(TypedDict):
    """Mappings associated with a VRF."""

    mappings: dict[MappingId, StaticMapping]


class ShowPlatformSoftwareNatFpActiveMappingStaticResult(TypedDict):
    """Static mappings indexed by VRF name and mapping ID."""

    vrfs: dict[VrfName, VrfMappings]


_FIELDS = (
    *MAPPING,
    re.compile(
        r"VRF name:\s*(?P<vrf>[^,]*),\s*VRF id:\s*(?P<vrf_id>[^,]*),\s*"
        r"Table id:\s*(?P<table_id>.*)"
    ),
    re.compile(
        r"Domain:\s*(?P<domain>[^,]*),\s*Lookup:\s*(?P<lookup>[^,]*),\s*"
        r"Proto:\s*(?P<protocol>.*)"
    ),
    re.compile(
        r"Local addr:\s*(?P<local_address>[^,]*),\s*Local port:\s*(?P<local_port>.*)"
    ),
    re.compile(
        r"Global addr:\s*(?P<global_address>[^,]*),\s*"
        r"Global port:\s*(?P<global_port>.*)"
    ),
    re.compile(r"Network mask:\s*(?P<network_mask>.*)"),
    re.compile(r"Pool ID:\s*(?P<pool_id>.*)"),
    re.compile(r"IG is interface address:\s*(?P<ig_is_interface_address>.*)"),
)
_NUMBERS = {"vrf_id", "table_id", "local_port", "global_port", "pool_id"}


@register(OS.CISCO_IOSXE, "show platform software nat fp active mapping static")
class ShowPlatformSoftwareNatFpActiveMappingStaticParser(
    BaseParser[
        ShowPlatformSoftwareNatFpActiveMappingStaticResult,
        "ShowPlatformSoftwareNatFpActiveMappingStaticResultWithNulls",
    ]
):
    """Parse static forwarding processor NAT mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareNatFpActiveMappingStaticResult:
        """Group static mappings by the VRF printed in each block."""
        vrfs: dict[str, VrfMappings] = {}
        for header, lines in config_blocks(
            output, "static mapping", r"Mapping id:\s*(\d+)"
        ):
            fields = config_fields(header, lines, _FIELDS, _NUMBERS)
            vrf = fields.pop("vrf", None)
            if not isinstance(vrf, str):
                raise ValueError(f"Missing VRF for {header[0]}")
            group = vrfs.setdefault(vrf, VrfMappings(mappings={}))
            add(group["mappings"], header[1], cast(StaticMapping, fields), header[0])
        return {"vrfs": vrfs}
