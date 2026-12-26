"""Parse NX-OS PIM VRF details and announcement timers."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._multicast import aligned
from muninn.parsers.nxos._routing import fields, interface_name
from muninn.parsers.nxos._tables import NUMBER, blocks, wrapped
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_pim_vrf_internal import (
        ShowIpPimVrfInternalResultWithNulls,
    )


class PimVrf(TypedDict, total=False):
    """PIM table, feature flags, and announcement settings."""

    vrf_id: int
    table_id: str
    interface_count: int
    bfd_enabled: str
    mvpn_enabled: str
    rp_change: str
    vxlan_vni_id: int
    pfm_sd: str
    group_range: str
    originator_interface: str
    originator_ip: str
    announcement_interval_seconds: int
    announcement_gap_ms: int
    announcement_rate: int
    holdtime_seconds: int


class ShowIpPimVrfInternalResult(TypedDict):
    """PIM settings by VRF name."""

    vrfs: dict[VrfName, PimVrf]


_HEADERS = [
    "PIM Enabled VRFs",
    "VRF Name VRF Table Interface BFD MVPN",
    "ID ID Count Enabled Enabled",
]
_VRF = (
    rf"(\S+)\s+(?P<vrf_id>{NUMBER})\s+"
    rf"(?P<table_id>\S+)\s+(?P<interface_count>{NUMBER})\s+(?P<bfd_enabled>\S+)\s+(?P<mvpn_enabled>\S+)"
)
_FIELDS = (
    _VRF,
    r"PIM RP change: (?P<rp_change>.+)",
    r"PIM VxLAN VNI ID: (?P<vxlan_vni_id>\S+)",
    r"PIM pfm-sd : (?P<pfm_sd>.+)",
    r"group range : (?P<group_range>\S+)",
    r"originator interface : (?P<originator_interface>\S+)",
    r"originator ip : (?P<originator_ip>\S+)",
    r"announcement interval : (?P<announcement_interval_seconds>\S+) seconds",
    r"announcement gap : (?P<announcement_gap_ms>\S+) milliseconds",
    r"announcement rate : (?P<announcement_rate>\S+)",
    r"holdtime : (?P<holdtime_seconds>\S+) seconds",
)


@register(OS.CISCO_NXOS, "show ip pim vrf internal")
class ShowIpPimVrfInternalParser(
    BaseParser[ShowIpPimVrfInternalResult, "ShowIpPimVrfInternalResultWithNulls"]
):
    """Parse PIM VRF details and announcement timers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpPimVrfInternalResult:
        """Parse the CLI output."""
        rows = list(lines(output, "show ip pim vrf internal"))
        if [" ".join(row.split()) for row in rows[:3]] != _HEADERS:
            raise ValueError(f"Expected PIM VRF columns: {rows[:3]}")
        vrfs: dict[str, PimVrf] = {}
        starts = (
            0,
            *(
                rows[1].index(label, 1)
                for label in ("VRF", "Table", "Interface", "BFD", "MVPN")
            ),
        )
        records = (
            aligned(row, starts) if ":" not in row else row
            for row in wrapped(rows[3:], _VRF)
        )
        for header, body in blocks(records, _VRF):
            entry = cast(
                PimVrf,
                fields(
                    [header[0], *body],
                    _FIELDS,
                    vrf_id=int,
                    interface_count=int,
                    vxlan_vni_id=int,
                    originator_interface=interface_name,
                    announcement_interval_seconds=int,
                    announcement_gap_ms=int,
                    announcement_rate=int,
                    holdtime_seconds=int,
                ),
            )
            insert(vrfs, header[1], entry, header[0])
        return {"vrfs": vrfs}
