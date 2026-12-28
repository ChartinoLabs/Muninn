"""Parse Linux bluetoothctl show output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._shell_output import command_lines

if TYPE_CHECKING:
    from muninn.nulls.linux.bluetoothctl_show import BluetoothctlShowResultWithNulls

Uuid = Annotated[str, SchemaDoc("Bluetooth service UUID.")]


class Number(TypedDict):
    """Hexadecimal and decimal representations printed together."""

    hex: str
    decimal: int


class AdvertisingFeatures(TypedDict, total=False):
    """Advertising instances and supported options."""

    active_instances: Number
    supported_instances: Number
    supported_includes: list[str]
    supported_secondary_channels: list[str]


class BluetoothctlShowResult(TypedDict):
    """Local controller identity, flags, services, and advertising support."""

    controller: str
    address_type: str
    manufacturer: NotRequired[Number]
    version: NotRequired[Number]
    name: NotRequired[str]
    alias: NotRequired[str]
    device_class: NotRequired[Number]
    powered: NotRequired[bool]
    discoverable: NotRequired[bool]
    discoverable_timeout: NotRequired[Number]
    pairable: NotRequired[bool]
    uuids: NotRequired[dict[Uuid, str]]
    modalias: NotRequired[str]
    discovering: NotRequired[bool]
    roles: NotRequired[list[str]]
    advertising_features: NotRequired[AdvertisingFeatures]


def _value(key: str, value: str, line: str) -> Number | str | bool:
    if key in {"powered", "discoverable", "pairable", "discovering"}:
        if value.lower() not in {"yes", "no"}:
            raise ValueError(line)
        return value.lower() == "yes"
    if key in {"name", "alias", "modalias"}:
        return value
    if m := re.fullmatch(r"(0x[\da-fA-F]+) \((\d+)\)", value):
        return Number(hex=m[1], decimal=int(m[2]))
    raise ValueError(line)


def _field(data: dict[str, object], schema: type, line: str) -> None:
    label, sep, value = line.partition(":")
    key = re.sub(r"(?<=[a-z])([A-Z])", r"_\1", label).lower()
    key = {"class": "device_class", "uuid": "uuids"}.get(key, key)
    if not sep or key not in schema.__annotations__ or key == "advertising_features":
        raise ValueError(line)
    value = value.strip()
    if not populated(value):
        return
    if key == "uuids":
        uuids = cast(dict[str, str], data.setdefault(key, {}))
        if (
            not (m := re.fullmatch(r"(.+?)\s+\(([\da-fA-F-]+)\)", value))
            or m[2] in uuids
        ):
            raise ValueError(line)
        uuids[m[2]] = m[1]
    elif key in {"roles", "supported_includes", "supported_secondary_channels"}:
        cast(list[str], data.setdefault(key, [])).append(value)
    elif key in data:
        raise ValueError(line)
    else:
        data[key] = _value(key, value, line)


@register(OS.LINUX, "bluetoothctl show")
class BluetoothctlShowParser(
    BaseParser[BluetoothctlShowResult, "BluetoothctlShowResultWithNulls"]
):
    """Parse bluetoothctl show on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> BluetoothctlShowResult:
        """Read the CLI output."""
        rows = command_lines(output, "bluetoothctl show")
        if not rows or not (
            m := re.fullmatch(rf"Controller ({MAC_ADDRESS_COLON}) \((\S+)\)", rows[0])
        ):
            raise ValueError(f"Invalid controller: {rows[:1]}")
        result: dict[str, object] = {"controller": m[1], "address_type": m[2]}
        advertising: dict[str, object] = {}
        for row in rows[1:]:
            if row == "Advertising Features:" and "advertising_features" not in result:
                result["advertising_features"] = advertising
            elif "advertising_features" in result:
                _field(advertising, AdvertisingFeatures, row)
            else:
                _field(result, BluetoothctlShowResult, row)
        return cast(BluetoothctlShowResult, result)
