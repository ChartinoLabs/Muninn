"""Parse 'show nve ethernet-segment' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fabric import Field, blocks, boolean, insert, interface, read_fields
from ._nve import ESI, Esi

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nve_ethernet_segment import (
        ShowNveEthernetSegmentResultWithNulls,
    )


class EthernetSegment(TypedDict, total=False):
    """Ethernet segment state, designated forwarders, and route installation."""

    parent_interface: str
    es_state: str
    port_channel_state: str
    nve_interface: str
    nve_state: str
    host_learning_mode: str
    active_vlans: str
    df_vlans: str
    active_vnis: str
    df_bds: str
    df_vnis: str
    cc_failed_for_vlans: str
    vlan_cc_timer: str
    number_of_es_members: int
    my_ordinal: int
    df_timer_start_time: str
    config_state: str
    df_list: list[str]
    es_route_added_to_l2rib: bool
    ead_es_routes_added_to_l2rib: bool
    ead_evi_route_timer_age: str
    ead_evi_timer_duration: str
    esi_type: str
    esi_df_election_mode: str


class ShowNveEthernetSegmentResult(TypedDict):
    """Ethernet segments by ESI."""

    ethernet_segments: dict[Esi, EthernetSegment]


_FIELDS: dict[str, Field] = {
    "Parent interface": ("parent_interface", interface),
    "ES State": ("es_state", str),
    "Port-channel state": ("port_channel_state", str),
    "NVE Interface": ("nve_interface", interface),
    "NVE State": ("nve_state", str),
    "Host Learning Mode": ("host_learning_mode", str),
    "Active Vlans": ("active_vlans", str),
    "DF Vlans": ("df_vlans", str),
    "Active VNIs": ("active_vnis", str),
    "DF BDs": ("df_bds", str),
    "DF VNIs": ("df_vnis", str),
    "CC failed for VLANs": ("cc_failed_for_vlans", str),
    "EAD/EVI timer duration": ("ead_evi_timer_duration", str),
    "VLAN CC timer": ("vlan_cc_timer", str),
    "Number of ES members": ("number_of_es_members", int),
    "My ordinal": ("my_ordinal", int),
    "DF timer start time": ("df_timer_start_time", str),
    "Config State": ("config_state", str),
    "DF List": ("df_list", str.split),
    "ES route added to L2RIB": ("es_route_added_to_l2rib", boolean),
    "EAD/ES routes added to L2RIB": ("ead_es_routes_added_to_l2rib", boolean),
    "EAD/EVI route timer age": ("ead_evi_route_timer_age", str),
    "ESI type": ("esi_type", str),
    "ESI DF election mode": ("esi_df_election_mode", str),
}


@register(OS.CISCO_NXOS, "show nve ethernet-segment")
class ShowNveEthernetSegmentParser(
    BaseParser[ShowNveEthernetSegmentResult, "ShowNveEthernetSegmentResultWithNulls"]
):
    """Parse 'show nve ethernet-segment' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VXLAN, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowNveEthernetSegmentResult:
        """Keep the printed VLAN and VNI ranges intact."""
        segments: dict[str, EthernetSegment] = {}
        for header, lines in blocks(output, "ESI:"):
            match = re.fullmatch(rf"ESI:\s*({ESI})", header)
            if not match:
                raise ValueError(f"Invalid ESI: {header}")
            fields = read_fields(lines, _FIELDS)
            if not fields:
                raise ValueError(f"Missing segment details for {header}")
            insert(segments, match[1], cast(EthernetSegment, fields), header)
        return ShowNveEthernetSegmentResult(ethernet_segments=segments)
