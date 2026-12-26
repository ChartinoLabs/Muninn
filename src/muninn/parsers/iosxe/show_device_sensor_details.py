"""Parse IOS-XE show device-sensor details output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_sensor_details import (
        ShowDeviceSensorDetailsResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Sensor protocol name.")]


class SensorProtocol(TypedDict):
    """Protocol registration and TLV limit."""

    registration: NotRequired[str]
    proto_tlv_limit: NotRequired[int]


class ShowDeviceSensorDetailsResult(TypedDict):
    """Sensor status, protocols, and filter configuration."""

    status: NotRequired[str]
    protocols: NotRequired[dict[Protocol, SensorProtocol]]
    protocol_filters: NotRequired[dict[Protocol, list[str]]]


def _protocols(lines: Lines) -> dict[str, SensorProtocol]:
    lines.expect("-+")
    protocols: dict[str, SensorProtocol] = {}
    while row := lines.take(rf"(\S+)\s+(.+?)\s+Proto Tlv Limit\s*=\s*{NUMBER}"):
        entry = SensorProtocol()
        if has_value(row[2]):
            entry["registration"] = row[2]
        if row[3]:
            entry["proto_tlv_limit"] = int(row[3])
        add(protocols, row[1], entry, row[0])
    if not protocols:
        raise ValueError(f"Missing sensor protocols: {lines.next_line}")
    return protocols


@register(OS.CISCO_IOSXE, "show device-sensor details")
class ShowDeviceSensorDetailsParser(
    BaseParser[ShowDeviceSensorDetailsResult, "ShowDeviceSensorDetailsResultWithNulls"]
):
    """Parse show device-sensor details on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceSensorDetailsResult:
        """Read the CLI output."""
        lines = Lines(output, "show device-sensor details")
        lines.expect("Device-Sensor Details")
        lines.expect("-+")
        result = ShowDeviceSensorDetailsResult()
        if status := lines.value(r"Status\s*=\s*(.+)"):
            result["status"] = status
        if lines.take("Protocols:"):
            result["protocols"] = _protocols(lines)
        if lines.take("Protocol Filter Configuration:"):
            lines.expect("-+")
            result["protocol_filters"] = {}
            while lines.next_line:
                row = lines.expect(r"(\S+)\s{2,}(.+)")
                # Filter values line up in one column across protocols.
                if row.start(2) != 16 and row[1] not in result.get("protocols", {}):
                    raise ValueError(f"Misaligned sensor filter: {row[0]}")
                filters = [row[2]] if has_value(row[2]) else []
                add(result["protocol_filters"], row[1], filters, row[0])
        lines.finish()
        if not result:
            raise ValueError("Missing sensor details")
        return result
