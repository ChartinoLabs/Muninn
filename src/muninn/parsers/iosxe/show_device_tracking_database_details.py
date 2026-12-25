"""Parse IOS-XE show device-tracking database details output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import MISSING, NUMBER, counts, present, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_device_tracking_database import (
    BindingAddress,
    BindingReport,
    read_legend,
    read_mac_summary,
)
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME,
    IPV4_ADDRESS,
    MAC_ADDRESS,
    SEPARATOR_DASH,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_database_details import (
        ShowDeviceTrackingDatabaseDetailsResultWithNulls,
    )


LimitScope = Annotated[str, SchemaDoc("Binding limit label, such as max/port.")]
Counter = Annotated[str, SchemaDoc("Current binding table counter.")]
State = Annotated[str, SchemaDoc("Binding state or the printed total.")]


class DetailedBinding(TypedDict):
    """A binding with port mode, primary VLAN, and policy details."""

    code: str
    link_layer_address: str
    interface: str
    link_layer_flag: NotRequired[str]
    mode: NotRequired[str]
    primary_vlan: NotRequired[int]
    preference_level: NotRequired[str]
    age: NotRequired[str]
    state: NotRequired[str]
    time_left: NotRequired[str]
    filter: NotRequired[str]
    in_crimson: NotRequired[str]
    client_id: NotRequired[str]
    session_id: NotRequired[str]
    policy: NotRequired[str]
    feature: NotRequired[str]


TransactionId = Annotated[str, SchemaDoc("Transaction ID from the TID column.")]


class Transaction(TypedDict):
    """MAC and port associated with one TID."""

    vlan: NotRequired[int]
    mac_address: str
    interface: str


class ShowDeviceTrackingDatabaseDetailsResult(BindingReport):
    """Binding table settings, counters, and VLAN observations."""

    interface: NotRequired[str]
    vlan: NotRequired[int]
    entries: NotRequired[int]
    dynamic: NotRequired[int]
    configuration: NotRequired[dict[LimitScope, str | int]]
    current_counters: NotRequired[dict[Counter, int]]
    counters_by_state: NotRequired[dict[State, int]]
    transactions: NotRequired[dict[TransactionId, Transaction]]
    vlans: dict[VlanId, dict[BindingAddress, list[DetailedBinding]]]


_HEADER = (
    r"Network Layer Address\s+Link Layer Address\s+Interface\s+mode\s+"
    r"vlan\(prim\)\s+prlvl\s+age\s+state\s+Time left\s+Filter\s+In Crimson\s+"
    r"Client ID\s+(?:Session ID\s+)?Policy \(feature\)"
)
_PREFIX = (
    rf"(?P<code>\S+)\s+(?P<address>{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:]+)\s+"
    rf"(?P<mac>{MAC_ADDRESS})\((?P<link_layer_flag>\S+)\)\s+"
    rf"(?P<port>{INTERFACE_NAME})"
)
_TIMER = r"\d+ \w+(?: try \d+)?(?:\(\d+ \w+\))?"
_ROW = (
    _PREFIX + r"(?:(?:\s+|(?=[A-Za-z]))(?P<mode>\S+))?\s+"
    rf"(?P<vlan>\d+)\s*\(\s*(?P<primary>{NUMBER})\)\s+"
    r"(?P<preference_level>\S+)\s+(?P<age>\S+)\s+(?P<state>\S+)\s+"
    rf"(?:(?P<time_left>{_TIMER}|\S+)\s+)?"
    rf"(?P<filter>\S+)\s+(?P<in_crimson>\S+)\s+(?P<client_id>{MAC_ADDRESS}|{MISSING})"
)
_POLICY = r"(?:\s+(?P<policy>\S+)\s+\((?P<feature>[^)]+)\))?"


def _summary(lines: Lines, result: ShowDeviceTrackingDatabaseDetailsResult) -> None:
    if lines.take(r"TID\s+Vlan\s+MAC\s+Interface"):
        result["transactions"] = {}
        while tid := lines.take(
            rf"(\S+)\s+({NUMBER})\s+({MAC_ADDRESS})\s+({INTERFACE_NAME})"
        ):
            transaction = Transaction(
                mac_address=tid[3],
                interface=canonical_interface_name(tid[4], os=OS.CISCO_IOSXE),
            )
            if tid[2].isdecimal():
                transaction["vlan"] = int(tid[2])
            add(result["transactions"], tid[1], transaction, tid[0])
    if row := lines.take(
        rf"portDB has ({NUMBER}) entries for interface ({INTERFACE_NAME}), "
        rf"({NUMBER}) dynamic"
    ):
        result["interface"] = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
    elif row := lines.take(
        rf"vlanDB has ({NUMBER}) entries for vlan (\d+), ({NUMBER}) dynamic"
    ):
        result["vlan"] = int(row[2])
    else:
        return
    if row[1].isdecimal():
        result["entries"] = int(row[1])
    if row[3].isdecimal():
        result["dynamic"] = int(row[3])


def _configuration(lines: Lines) -> dict[str, str | int]:
    lines.take(SEPARATOR_DASH)
    limits: dict[str, str] = {}
    while row := lines.take(r"(max/\S+?)\s*:\s*(.+)"):
        if row[1] in limits:
            raise ValueError(f"Duplicate limit: {row[0]}")
        limits[row[1]] = row[2]
    return {
        key: int(value) if value.isdecimal() else value
        for key, value in limits.items()
        if present(value)
    }


def _counters(lines: Lines) -> dict[str, int]:
    lines.take(SEPARATOR_DASH)
    values: dict[str, str] = {}
    while row := lines.take(rf"(\S+)\s*:\s*({NUMBER})"):
        if row[1] in values:
            raise ValueError(f"Duplicate counter: {row[0]}")
        values[row[1]] = row[2]
    return counts(values)


def _binding_row(lines: Lines, pattern: str) -> re.Match[str]:
    if port := lines.take(_PREFIX):
        lines.rows.appendleft(port[0] + " " + lines.expect(r".+")[0])
    line = lines.next_line
    # Anchor the fixed-width columns to vlan(prim). A long retry/lease
    # timer moves the Filter, In Crimson, and Client ID columns together.
    if primary := re.search(rf"\(\s*{NUMBER}\)      ", line):
        offset = primary.end()
        for width in (11, 11, 11, 17, 11, 13, 19):
            if width == 17:
                if timer := re.match(_TIMER, line[offset:]):
                    width = max(width, timer.end() + 1)
            elif line[offset : offset + width] == " " * width:
                line = line[:offset] + "-" + line[offset + 1 :]
            offset += width
    lines.rows[0] = line
    return lines.expect(pattern)


def _binding(
    result: ShowDeviceTrackingDatabaseDetailsResult, row: re.Match[str]
) -> None:
    entry = DetailedBinding(
        code=row["code"],
        link_layer_address=row["mac"],
        interface=canonical_interface_name(row["port"], os=OS.CISCO_IOSXE),
    )
    if row["primary"].isdecimal():
        entry["primary_vlan"] = int(row["primary"])
    for key in (
        "link_layer_flag",
        "mode",
        "age",
        "preference_level",
        "state",
        "time_left",
        "filter",
        "in_crimson",
        "client_id",
        "session_id",
        "policy",
        "feature",
    ):
        value = row[key]
        if present(value) and value != "(unspecified)":
            cast(dict[str, str], entry)[key] = value
    vlan = result["vlans"].setdefault(row["vlan"], {})
    observations = vlan.setdefault(row["address"], [])
    if entry in observations:
        raise ValueError(f"Duplicate binding: {row[0]}")
    observations.append(entry)


_MAC_COMMAND = rf"show device-tracking database mac (?P<mac>{MAC_ADDRESS}) details"
_COMMAND = "show device-tracking database details"
_VLAN_COMMAND = r"show device-tracking database vlan (?P<vlan>\d+) details"


_INTERFACE_COMMAND = (
    r"show device-tracking database interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) details"
)


@register(
    OS.CISCO_IOSXE,
    _MAC_COMMAND,
    doc_template="show device-tracking database mac <mac> details",
)
@register(
    OS.CISCO_IOSXE,
    _VLAN_COMMAND,
    doc_template="show device-tracking database vlan <vlan> details",
)
@register(
    OS.CISCO_IOSXE,
    _INTERFACE_COMMAND,
    doc_template="show device-tracking database interface <interface> details",
)
@register(OS.CISCO_IOSXE, _COMMAND)
class ShowDeviceTrackingDatabaseDetailsParser(
    BaseParser[
        ShowDeviceTrackingDatabaseDetailsResult,
        "ShowDeviceTrackingDatabaseDetailsResultWithNulls",
    ]
):
    """Parse show device-tracking database details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingDatabaseDetailsResult:
        """Read the CLI output."""
        lines = report_lines(
            output, f"{_MAC_COMMAND}|{_VLAN_COMMAND}|{_INTERFACE_COMMAND}|{_COMMAND}"
        )
        result = ShowDeviceTrackingDatabaseDetailsResult(vlans={})
        _summary(lines, result)
        if lines.take("Binding table configuration:"):
            result["configuration"] = _configuration(lines)
        if lines.take("Binding table current counters:"):
            result["current_counters"] = _counters(lines)
        if lines.take("Binding table counters by state:"):
            result["counters_by_state"] = _counters(lines)
        read_legend(lines, result)
        header = lines.expect(_HEADER)
        # Some rows print the unspecified marker even without a Session ID heading.
        session = r"\S+" if "Session ID" in header[0] else r"\(unspecified\)"
        pattern = _ROW + rf"(?:\s+(?P<session_id>{session}))?" + _POLICY
        while lines.next_line:
            if read_mac_summary(lines, result):
                continue
            _binding(result, _binding_row(lines, pattern))
        if not result["vlans"]:
            raise ValueError("Missing detailed bindings")
        return result
