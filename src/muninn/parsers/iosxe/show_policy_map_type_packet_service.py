"""Parse IOS-XE show policy-map type packet-service output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_type_packet_service import (
        ShowPolicyMapTypePacketServiceResultWithNulls,
    )

PolicyMapName = Annotated[str, SchemaDoc("Packet service policy map name.")]
ClassName = Annotated[str, SchemaDoc("Packet service class name.")]


class Capture(TypedDict):
    """Packet capture configuration."""

    name: NotRequired[str]
    limit_packet_rate: NotRequired[int]
    ip_type: NotRequired[str]


class PacketServiceClass(TypedDict):
    """Packet service class actions."""

    capture: NotRequired[Capture]


class PacketServicePolicy(TypedDict):
    """Classes under one packet service policy."""

    classes: dict[ClassName, PacketServiceClass]


class ShowPolicyMapTypePacketServiceResult(TypedDict):
    """Packet service policy maps."""

    policy_maps: dict[PolicyMapName, PacketServicePolicy]


def _capture(lines: Lines) -> Capture:
    capture = Capture()
    if name := lines.value(r"name (.+)"):
        capture["name"] = name
    if (limit := lines.number(r"limit packet-rate (.+)")) is not None:
        capture["limit_packet_rate"] = limit
    if ip_type := lines.value(r"ip_type (.+)"):
        capture["ip_type"] = ip_type
    return capture


@register(OS.CISCO_IOSXE, "show policy-map type packet-service")
class ShowPolicyMapTypePacketServiceParser(
    BaseParser[
        ShowPolicyMapTypePacketServiceResult,
        "ShowPolicyMapTypePacketServiceResultWithNulls",
    ]
):
    """Parse show policy-map type packet-service."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapTypePacketServiceResult:
        """Read the reported entries."""
        lines = Lines(output, "show policy-map type packet-service")
        policies: dict[str, PacketServicePolicy] = {}
        while lines.rows:
            row = lines.expect(r"Policy Map type packet-service (\S+)")
            classes: dict[str, PacketServiceClass] = {}
            while header := lines.take(r"Class (\S+)"):
                entry = PacketServiceClass()
                if lines.take("capture"):
                    entry["capture"] = _capture(lines)
                add(classes, header[1], entry, header[0])
            if not classes:
                raise ValueError(f"Missing classes under {row[0]}: {lines.next_line}")
            add(policies, row[1], PacketServicePolicy(classes=classes), row[0])
        return ShowPolicyMapTypePacketServiceResult(policy_maps=policies)
