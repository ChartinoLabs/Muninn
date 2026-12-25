"""Parse IOS-XE show device-sensor cache output."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import ClientMac, is_reported, report_rows
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME,
    MAC_ADDRESS,
    SEPARATOR_DASH_RE,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_sensor_cache import (
        ShowDeviceSensorCacheResultWithNulls,
    )

Protocol = Annotated[str, SchemaDoc("Sensor protocol name.")]
OptionType = Annotated[str, SchemaDoc("Numeric type within the protocol.")]


class SensorOption(TypedDict):
    """One option with the wrapped hex and text columns reassembled."""

    name: str
    length: NotRequired[int]
    value: str
    text: NotRequired[str]


class SensorClient(TypedDict):
    """Options by protocol and type."""

    protocols: dict[Protocol, dict[OptionType, SensorOption]]


class ShowDeviceSensorCacheResult(TypedDict):
    """Sensor cache by interface and MAC address."""

    interfaces: dict[InterfaceName, dict[ClientMac, SensorClient]]


_DEVICE = re.compile(rf"Device: ({MAC_ADDRESS}) on port ({INTERFACE_NAME})")
_HEADER = re.compile(r"Proto\s+Type:Name\s+Len\s+Value\s+Text")
_OPTION = re.compile(r"(\S+)\s+(\d+):(\S+)\s+(\S+)\s+")
_HEX = re.compile(r"[\da-fA-F]{2}(?: [\da-fA-F]{2})*")


def _options(rows: deque[str]) -> SensorClient:
    if not rows or not SEPARATOR_DASH_RE.fullmatch(rows[0]):
        raise ValueError(f"Expected separator, got: {rows[0] if rows else 'end'}")
    rows.popleft()
    if not rows or not _HEADER.fullmatch(rows[0].rstrip()):
        raise ValueError(f"Expected sensor heading, got: {rows[0] if rows else 'end'}")
    header = rows.popleft()
    start, end = header.index("Value"), header.index("Text")
    client = SensorClient(protocols={})
    while rows and not _DEVICE.fullmatch(rows[0].strip()):
        match = _OPTION.match(rows[0])
        if not match:
            raise ValueError(f"Invalid sensor option: {rows[0]}")
        options = client["protocols"].setdefault(match[1], {})
        if match[2] in options:
            raise ValueError(f"Duplicate sensor option: {rows[0]}")
        options[match[2]] = _option(rows, match, start, end)
    if not client["protocols"]:
        raise ValueError("No sensor options")
    return client


def _option(
    rows: deque[str], match: re.Match[str], start: int, end: int
) -> SensorOption:
    # Text can begin or end with a space and can itself look like hex.
    if is_reported(match[4]) and not match[4].isdecimal():
        raise ValueError(f"Invalid sensor length: {rows[0]}")
    values = []
    text = []
    # An overlong name can push both value columns to the right on the first
    # line. Continuations always start under the column headings.
    offset = match.end() - start
    while True:
        row = rows.popleft()
        value = row[start + offset : end + offset].strip()
        if not _HEX.fullmatch(value):
            raise ValueError(f"Invalid sensor value: {row}")
        values.append(value)
        if row[end + offset :].strip():
            text.append(row[end + offset :])
        offset = 0
        if not rows or rows[0][:start].strip():
            break
    option = SensorOption(name=match[3], value=" ".join(values))
    if match[4].isdecimal():
        option["length"] = int(match[4])
    if text:
        option["text"] = "".join(text)
    return option


@register(
    OS.CISCO_IOSXE,
    rf"show device-sensor cache interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show device-sensor cache interface <interface>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show device-sensor cache mac (?P<mac_address>{MAC_ADDRESS})",
    doc_template="show device-sensor cache mac <mac-address>",
)
@register(OS.CISCO_IOSXE, "show device-sensor cache all")
class ShowDeviceSensorCacheParser(
    BaseParser[ShowDeviceSensorCacheResult, "ShowDeviceSensorCacheResultWithNulls"]
):
    """Parse show device-sensor cache on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceSensorCacheResult:
        """Read the CLI output."""
        rows = report_rows(
            output, r"show device-sensor cache (?:all|mac \S+|interface .+)"
        )
        result = ShowDeviceSensorCacheResult(interfaces={})
        while rows:
            row = rows.popleft()
            match = _DEVICE.fullmatch(row.strip())
            if not match:
                raise ValueError(f"Invalid sensor client: {row}")
            port = canonical_interface_name(match[2], os=OS.CISCO_IOSXE)
            clients = result["interfaces"].setdefault(port, {})
            if match[1] in clients:
                raise ValueError(f"Duplicate sensor client: {row}")
            clients[match[1]] = _options(rows)
        return result
