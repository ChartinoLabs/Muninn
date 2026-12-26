"""Parse IOS-XE firewall zone configurations."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_firewall_active_zones import (
        ShowPlatformSoftwareFirewallActiveZonesResultWithNulls,
    )


ZoneName = Annotated[str, SchemaDoc("Firewall zone name.")]


class ZoneEntry(TypedDict):
    """A zone can be listed without a parameter map or object ID."""

    zone_name: str
    parameter_map: NotRequired[str]
    obj_id: NotRequired[int]


class ShowPlatformSoftwareFirewallActiveZonesResult(TypedDict):
    """Forwarding manager firewall zones by name."""

    zones: dict[ZoneName, ZoneEntry]


@register(
    OS.CISCO_IOSXE,
    r"show platform software firewall (?P<processor>fp|rp) active zones",
    doc_template="show platform software firewall <processor> active zones",
)
class ShowPlatformSoftwareFirewallActiveZonesParser(
    BaseParser[
        ShowPlatformSoftwareFirewallActiveZonesResult,
        "ShowPlatformSoftwareFirewallActiveZonesResultWithNulls",
    ]
):
    """Parse firewall zone configurations on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFirewallActiveZonesResult:
        """Read RP and FP zones, including unbound zones."""
        lines = Lines(output, "show platform software firewall (?:fp|rp) active zones")
        lines.expect("Forwarding Manager Firewall Zone Configurations")
        zones: dict[str, ZoneEntry] = {}
        while lines.rows:
            row = lines.expect(
                r"Zone Name:\s*([^,\s]+),\s*parameter-map:\s*([^,]*?)\s*"
                rf"(?:,\s*Obj-id\s+{NUMBER})?"
            )
            zone = ZoneEntry(zone_name=row[1])
            if not is_placeholder(row[2]) and row[2].lower() not in {"(null)", "null"}:
                zone["parameter_map"] = row[2]
            if row[3]:
                zone["obj_id"] = int(row[3])
            add(zones, row[1], zone, row[0])
        if not zones:
            raise ValueError("Missing firewall zones")
        return {"zones": zones}
