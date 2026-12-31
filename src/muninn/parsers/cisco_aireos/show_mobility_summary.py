"""Parse 'show mobility summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    aligned,
    cells,
    heading,
    lines,
    match,
    put,
    settings,
    split_at,
)
from muninn.patterns import MAC_ADDRESS_COLON_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_mobility_summary import (
        ShowMobilitySummaryResultWithNulls,
    )


ControllerMac = Annotated[str, SchemaDoc("Controller MAC address.")]


class Controller(TypedDict, total=False):
    """Mobility group controller."""

    ip_address: str
    group_name: str
    multicast_ip: str
    status: str


class ShowMobilitySummaryResult(TypedDict, total=False):
    """Mobility settings and group membership."""

    mobility_protocol_port: int
    default_mobility_domain: str
    multicast_mode: str
    mobility_domain_id_for_802_11r: str
    mobility_keepalive_interval: int
    mobility_keepalive_count: int
    mobility_group_members_configured: int
    mobility_control_message_dscp_value: int
    controllers: dict[ControllerMac, Controller]


_LABELS: dict[str, Field] = {
    "Mobility Protocol Port": ("mobility_protocol_port", int),
    "Default Mobility Domain": "default_mobility_domain",
    "Multicast Mode": "multicast_mode",
    "Mobility Domain ID for 802.11r": "mobility_domain_id_for_802_11r",
    "Mobility Keepalive Interval": ("mobility_keepalive_interval", int),
    "Mobility Keepalive Count": ("mobility_keepalive_count", int),
    "Mobility Group Members Configured": ("mobility_group_members_configured", int),
    "Mobility Control Message DSCP Value": ("mobility_control_message_dscp_value", int),
}


@register(OS.CISCO_AIREOS, "show mobility sum")
@register(OS.CISCO_AIREOS, "show mobility summary")
class ShowMobilitySummaryParser(
    BaseParser[ShowMobilitySummaryResult, "ShowMobilitySummaryResultWithNulls"]
):
    """Parse 'show mobility summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowMobilitySummaryResult:
        """Read controller membership and multiword status values."""
        before, rows = split_at(lines(output), "Controllers configured")
        result = settings(before, _LABELS)
        if (
            heading(rows[0]) != "Controllers configured in the Mobility Group"
            or len(rows) < 2
            or heading(rows[1])
            != "MAC Address IP Address Group Name Multicast IP Status"
        ):
            raise ValueError(f"Invalid mobility header: {rows[:2]}")
        controllers: dict[str, Controller] = {}
        starts = [
            rows[1].index(label)
            for label in ("MAC", "IP", "Group", "Multicast", "Status")
        ]
        for row in rows[2:]:
            parts = aligned(row, starts)
            if not parts:
                entry = match(r"(\S+)\s+(\S+)\s+(.+?)\s{2,}(\S+)\s+(.+)", row)
                parts = list(entry.groups())
            if not MAC_ADDRESS_COLON_RE.fullmatch(parts[0]):
                raise ValueError(f"Invalid controller: {row}")
            values = cells(
                row,
                ("ip_address", "group_name", "multicast_ip", "status"),
                parts[1:],
            )
            put(controllers, parts[0], cast(Controller, values), row)
        if not controllers and result.get("mobility_group_members_configured") != 0:
            raise ValueError("Missing controllers")
        result["controllers"] = controllers
        return cast(ShowMobilitySummaryResult, result)
