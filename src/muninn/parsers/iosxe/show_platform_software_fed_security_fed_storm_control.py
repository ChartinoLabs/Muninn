"""Parse IOS-XE FED storm control settings and counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fed_access import fed_lines, table_rows, yes_no
from muninn.parsers.iosxe._fields import add, labeled_fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_storm_control import (  # noqa: E501
        ShowPlatformSoftwareFedSecurityFedStormControlResultWithNulls,
    )


TrafficType = Annotated[str, SchemaDoc("Storm control traffic type.")]


class Traffic(TypedDict, total=False):
    """Suppression settings and counters for one traffic type."""

    configured: bool
    supp_type: str
    level: int
    low_level: int
    storm_exists: bool
    bytes_drop: int
    packets_drop: int
    bytes: int
    packets: int
    prev_bytes: int
    prev_packets: int
    current_rate: int


class ShowPlatformSoftwareFedSecurityFedStormControlResult(TypedDict):
    """Storm control by traffic type on the reported interface."""

    iif_id: NotRequired[str]
    iif_name: str
    action: NotRequired[str]
    speed_bps: NotRequired[int]
    traffic_types: dict[TrafficType, Traffic]


_LABELS = {
    "Supp Type": "supp_type",
    "Level": "level",
    "Low Level": "low_level",
    "Storm Exists": "storm_exists",
    "Bytes drop": "bytes_drop",
    "Packets drop": "packets_drop",
    "Bytes": "bytes",
    "Packets": "packets",
    "Prev Bytes": "prev_bytes",
    "Prev Packets": "prev_packets",
    "Current Rate": "current_rate",
}
_TRAFFIC = r"Traffic type:\s*(\S+)"


def _traffic(lines: Lines) -> Traffic:
    if lines.take("Storm Control Not Configured"):
        return {"configured": False}
    rows = []
    while lines.rows and not re.fullmatch(_TRAFFIC, lines.next_line):
        rows.append(lines.rows.popleft())
    if not rows:
        raise ValueError(f"Missing storm control settings before: {lines.next_line}")
    integers = set(_LABELS.values()) - {"supp_type", "storm_exists"}
    fields = labeled_fields(rows, _LABELS, integers)
    if "storm_exists" in fields:
        value = cast(str, fields["storm_exists"])
        fields["storm_exists"] = yes_no(value, f"Storm Exists : {value}")
    return cast(Traffic, fields)


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"security-fed storm-control if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed <mode> security-fed storm-control if-id <if-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed storm-control if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "security-fed storm-control if-id <if-id>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedStormControlParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedStormControlResult,
        "ShowPlatformSoftwareFedSecurityFedStormControlResultWithNulls",
    ]
):
    """Parse FED storm control settings and counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSecurityFedStormControlResult:
        """Read storm control settings and counters."""
        lines = fed_lines(output)
        lines.take("Platform Storm Control Information")
        if_id = lines.value(rf"IIF-ID\s*:\s*([\da-fA-F]+|{PLACEHOLDER})")
        name = lines.expect(r"IIF-Name\s*:\s*(\S+)")[1]
        result = ShowPlatformSoftwareFedSecurityFedStormControlResult(
            iif_name=canonical_interface_name(name, os=OS.CISCO_IOSXE),
            traffic_types={},
        )
        if if_id:
            result["iif_id"] = if_id
        if action := lines.value(r"Action\s*:\s*(.+)"):
            result["action"] = action
        if not lines.take(rf"Speed\s*:\s*{PLACEHOLDER}"):
            speed = lines.number(r"Speed\s*:\s*(.+)\s+BitsPerSecond")
            if speed is not None:
                result["speed_bps"] = speed
        for traffic in table_rows(lines, _TRAFFIC):
            add(result["traffic_types"], traffic[1], _traffic(lines), traffic[0])
        lines.finish()
        return result
