"""Parse IOS-XE show device-tracking database output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME,
    IPV4_ADDRESS,
    MAC_ADDRESS,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_database import (
        ShowDeviceTrackingDatabaseResultWithNulls,
    )

BindingCode = Annotated[str, SchemaDoc("Binding source code from the legend.")]
PreferenceFlag = Annotated[str, SchemaDoc("Preference level flag in hexadecimal.")]
BindingAddress = Annotated[str, SchemaDoc("Tracked IP address or prefix.")]


class Binding(TypedDict):
    """One observation of a network layer address."""

    code: str
    link_layer_address: str
    interface: str
    age: str
    preference_level: NotRequired[str]
    state: NotRequired[str]
    time_left: NotRequired[str]


class ShowDeviceTrackingDatabaseResult(TypedDict):
    """Table totals and ordered observations by VLAN and address."""

    codes: NotRequired[dict[BindingCode, str]]
    preference_flags: NotRequired[dict[PreferenceFlag, str]]
    entries: NotRequired[int]
    dynamic: NotRequired[int]
    limit: NotRequired[int]
    vlan: NotRequired[int]
    vlans: dict[VlanId, dict[BindingAddress, list[Binding]]]


_TABLE = re.compile(r"Binding Table has (\d+) entries, (\d+) dynamic \(limit (\d+)\)")
_VLAN = re.compile(r"vlanDB has (\d+) entries for vlan (\d+), (\d+) dynamic")
_ROW = re.compile(
    rf"(\S+)\s+({IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:/]+)\s+"
    rf"({MAC_ADDRESS}|any)\s+({INTERFACE_NAME}|any)"
    r"\s+(\d+)\s+(\S+)\s+(\S+)\s+([^\s\d]\S*)"
    r"(?:\s+((?:try \d+ )?\d+ \w+(?: try \d+)?(?:\(\d+ \w+\))?|\(\d+ \w+\)|\S+))?"
)


def _binding(result: ShowDeviceTrackingDatabaseResult, row: re.Match[str]) -> None:
    code, address, mac, port, vlan, level, age, state, left = row.groups()
    # The interface library expands Et but leaves the single-letter alias intact.
    port = re.sub(r"^E(?=\d)", "Et", port)
    entry = Binding(
        code=code,
        age=age,
        link_layer_address=mac,
        interface=canonical_interface_name(port, os=OS.CISCO_IOSXE),
    )
    if level.lower() not in {"n/a", "-", "none"}:
        entry["preference_level"] = level
    if state.lower() not in {"n/a", "-", "none"}:
        entry["state"] = state
    if left and left.lower() not in {"n/a", "-", "none"}:
        entry["time_left"] = left
    result["vlans"].setdefault(vlan, {}).setdefault(address, []).append(entry)


@register(OS.CISCO_IOSXE, r"show device-tracking database vlan (?P<vlan>\d+)")
@register(
    OS.CISCO_IOSXE,
    rf"show device-tracking database interface (?P<interface>{INTERFACE_ARGUMENT})",
)
@register(OS.CISCO_IOSXE, r"show device-tracking database")
class ShowDeviceTrackingDatabaseParser(
    BaseParser[
        ShowDeviceTrackingDatabaseResult, "ShowDeviceTrackingDatabaseResultWithNulls"
    ]
):
    """Parse show device-tracking database."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingDatabaseResult:
        """Extract show device-tracking database data."""
        result = ShowDeviceTrackingDatabaseResult(vlans={})
        codes = {"L", "ARP", "ND", "S", "DH6"}
        for raw in output.splitlines():
            line = raw.strip()
            if table := _TABLE.fullmatch(line):
                result["entries"], result["dynamic"], result["limit"] = map(
                    int, table.groups()
                )
            elif summary := _VLAN.fullmatch(line):
                result["entries"], result["vlan"], result["dynamic"] = map(
                    int, summary.groups()
                )
            elif line.startswith("Codes: "):
                result["codes"] = dict(
                    item.split(" - ", 1) for item in line[7:].split(", ")
                )
                codes.update(result["codes"])
            elif re.match(r"^[\da-fA-F]{4}:[^:]+?\s{2,}[\da-fA-F]{4}:", line):
                flags = result.setdefault("preference_flags", {})
                for item in re.split(r"\s{2,}", line):
                    flag, description = item.split(":", 1)
                    flags[flag] = description
            elif row := _ROW.fullmatch(line):
                _binding(result, row)
            elif line and line.split()[0] in codes:
                raise ValueError(f"Malformed binding: {line}")
        if not result["vlans"]:
            raise ValueError("Missing device tracking bindings")
        return result
