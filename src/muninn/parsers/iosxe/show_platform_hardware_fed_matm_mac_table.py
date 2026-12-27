"""Parse IOS-XE FED hardware MATM MAC entries."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, TypeVar, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

from ._fed_ifm import scalar
from ._fed_l2 import MacAddress
from ._fed_punt import report
from ._fields import CELL, add
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_matm_mac_table import (
        ShowPlatformHardwareFedMatmMacTableResultWithNulls,
    )


class Key(TypedDict, total=False):
    """Hardware lookup key."""

    vlan: int
    mac: str
    l3_if: int
    gpn: int
    epoch: int
    static: int
    flood_en: int
    vlan_lead_wless_flood_en: int
    client_home_asic: int
    learning_peerid: str
    learning_peerid_valid: int


class Mask(TypedDict, total=False):
    """Hardware lookup masks as printed."""

    vlan: str
    mac: str
    l3_if: str
    gpn: str
    epoch: str
    static: str
    flood_en: str
    vlan_lead_wless_flood_en: str
    client_home_asic: str
    learning_peerid: str
    learning_peerid_valid: str


class Source(TypedDict, total=False):
    """Source associated data."""

    need_to_learn: int
    lrn_v: int
    catchall: int
    static_mac: int
    chain_ptr_v: int
    chain_ptr: str
    static_entry_v: int
    auth_state: int
    auth_mode: int
    traf_mode: int
    is_src_ce: int


class Destination(TypedDict, total=False):
    """Destination associated data."""

    si: str
    bridge: int
    replicate: int
    blk_fwd_o: int
    v4_mac: int
    v6_mac: int
    catchall: int
    ign_src_lrn: int
    port_mask_o: str
    afd_cli_f: int
    afd_lbl: int
    priority: int
    dest_mod_idx: int
    destined_to_us: int
    pv_trunk: int


class MacEntry(TypedDict):
    """Hardware fields associated with a HEAD record."""

    key: Key
    mask: Mask
    src_ad: Source
    dst_ad: Destination


class ShowPlatformHardwareFedMatmMacTableResult(TypedDict):
    """Hardware MAC entries indexed by the VLAN and MAC in HEAD."""

    vlans: dict[VlanId, dict[MacAddress, MacEntry]]
    total_mac_addresses: NotRequired[int]


_T = TypeVar("_T")


def _section(lines: Lines, label: str, schema: type[_T]) -> _T:
    row = lines.expect(rf"{label}:\s*(.+)")
    # MASK omits the comma before learning_peerid.
    pairs = re.split(r",\s*|\s+(?=learning_peerid\s)", row[1])
    fields: dict[str, object] = {}
    seen: set[str] = set()
    for pair in pairs:
        match = re.fullmatch(rf"(\w+)\s+({CELL})", pair)
        if not match or match[1] in seen:
            raise ValueError(f"Invalid or repeated hardware field: {row[0]}")
        seen.add(match[1])
        if (value := scalar(schema, match[1], match[2], row[0])) is not None:
            fields[match[1]] = value
    return cast(_T, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) matm macTable",
    doc_template="show platform hardware fed switch <switch> matm macTable",
)
class ShowPlatformHardwareFedMatmMacTableParser(
    BaseParser[
        ShowPlatformHardwareFedMatmMacTableResult,
        "ShowPlatformHardwareFedMatmMacTableResultWithNulls",
    ]
):
    """Parse FED hardware MATM MAC entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedMatmMacTableResult:
        """Read hardware MATM MAC entries."""
        lines = report(output)
        vlans: dict[str, dict[str, MacEntry]] = {}
        while head := lines.take(rf"HEAD: MAC address ({MAC_ADDRESS}) in VLAN (\d+)"):
            record = MacEntry(
                key=_section(lines, "KEY", Key),
                mask=_section(lines, "MASK", Mask),
                src_ad=_section(lines, "SRC_AD", Source),
                dst_ad=_section(lines, "DST_AD", Destination),
            )
            add(vlans.setdefault(head[2], {}), head[1], record, head[0])
        result = ShowPlatformHardwareFedMatmMacTableResult(vlans=vlans)
        total = lines.number(r"Total Mac number of addresses::\s*(.+)")
        if total is not None:
            result["total_mac_addresses"] = total
        lines.finish()
        if not vlans:
            raise ValueError("Missing hardware MAC entries")
        return result
