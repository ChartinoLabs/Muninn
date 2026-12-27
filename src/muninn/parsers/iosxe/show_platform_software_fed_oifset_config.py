"""Parse IOS-XE FED outgoing interface set configuration."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, labeled_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_oifset_config import (
        ShowPlatformSoftwareFedOifsetConfigResultWithNulls,
    )


class Layer2Scale(TypedDict, total=False):
    """Layer 2 group limits."""

    group_max_entries: int
    group_max_oifs: int


class Layer3Scale(TypedDict, total=False):
    """Layer 3 route and SVI limits."""

    route_max_entries: int
    route_max_oifs: int
    svi_collapsed_scale: int


class ShowPlatformSoftwareFedOifsetConfigResult(TypedDict, total=False):
    """Platform, sharing settings, hold times, and scale limits."""

    fset_platform: str
    l2m_oif_share: str
    l3m_oif_share: str
    l3m_stats_prefer: str
    ssdp_hw_forwarding: str
    l2m_create_hold_time_ms: int
    l2m_delete_hold_time_ms: int
    l3m_create_hold_time_ms: int
    l3m_delete_hold_time_ms: int
    layer2_maximum_scale: Layer2Scale
    layer3_maximum_scale: Layer3Scale


_SCALE = {
    "Layer2 Maximum Scale": {
        "Group Max Entries": "group_max_entries",
        "Group Max Oifs": "group_max_oifs",
    },
    "Layer3 Maximum Scale": {
        "Route Max Entries": "route_max_entries",
        "Route Max Oifs": "route_max_oifs",
        "SVI Collapsed Scale": "svi_collapsed_scale",
    },
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) oifset config",
    doc_template="show platform software fed switch <switch> oifset config",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) oifset config",
    doc_template="show platform software fed <mode> oifset config",
)
class ShowPlatformSoftwareFedOifsetConfigParser(
    BaseParser[
        ShowPlatformSoftwareFedOifsetConfigResult,
        "ShowPlatformSoftwareFedOifsetConfigResultWithNulls",
    ]
):
    """Read FED outgoing interface set configuration."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedOifsetConfigResult:
        """Parse outgoing interface set configuration."""
        labels = {
            "Fset Platform": "fset_platform",
            "L2M Oif Share": "l2m_oif_share",
            "L3M Oif Share": "l3m_oif_share",
            "L3M Stats Prefer": "l3m_stats_prefer",
            "SSDP Hw Forwarding": "ssdp_hw_forwarding",
            "L2M Create Hold Time": "l2m_create_hold_time_ms",
            "L2M Delete Hold Time": "l2m_delete_hold_time_ms",
            "L3M Create Hold Time": "l3m_create_hold_time_ms",
            "L3M Delete Hold Time": "l3m_delete_hold_time_ms",
        }
        units = {k: "ms" for k in labels.values() if k.endswith("_ms")}
        rows = cli_lines(output)
        start = next((i for i, row in enumerate(rows) if row in _SCALE), len(rows))
        fields = labeled_fields(rows[:start], labels, set(units), units=units)
        for header, body in blocks(rows[start:], r"Layer[23] Maximum Scale"):
            limits = _SCALE[header[0]]
            key = header[0].lower().replace(" ", "_")
            add(
                fields,
                key,
                labeled_fields(body, limits, set(limits.values())),
                header[0],
            )
        if not fields:
            raise ValueError("Missing Fset configuration")
        return cast(ShowPlatformSoftwareFedOifsetConfigResult, fields)
