"""Parse IOS-XE show device-tracking database output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, present, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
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
    age: NotRequired[str]
    preference_level: NotRequired[str]
    state: NotRequired[str]
    time_left: NotRequired[str]


class MacSummary(TypedDict):
    """Binding counts for the requested MAC on one VLAN."""

    mac_address: str
    entries: NotRequired[int]
    dynamic: NotRequired[int]


class BindingReport(TypedDict):
    """Legend and optional per-VLAN MAC summaries."""

    mac_summaries: NotRequired[dict[VlanId, MacSummary]]
    codes: NotRequired[dict[BindingCode, str]]
    preference_flags: NotRequired[dict[PreferenceFlag, str]]


class ShowDeviceTrackingDatabaseResult(BindingReport):
    """Table totals and ordered observations by VLAN and address."""

    entries: NotRequired[int]
    dynamic: NotRequired[int]
    limit: NotRequired[int]
    vlan: NotRequired[int]
    vlans: dict[VlanId, dict[BindingAddress, list[Binding]]]


def read_legend(lines: Lines, result: BindingReport) -> None:
    """Read codes and preference flags in aligned or compact output."""
    if row := lines.take(r"Codes: (.+)"):
        codes: dict[str, str] = {}
        for item in row[1].split(", "):
            name, sep, desc = item.partition(" - ")
            if not sep or not desc or name in codes:
                raise ValueError(f"Invalid binding code: {row[0]}")
            codes[name] = desc
        result["codes"] = codes
    if lines.take(r"Preflevel flags \(prlvl\):"):
        flags: dict[str, str] = {}
        while lines.next_line and not lines.next_line.startswith("Network Layer"):
            row = lines.expect(r".+")
            for item in re.split(r"\s+(?=[\da-fA-F]{4}:)", row[0]):
                key, _, value = item.partition(":")
                if not value or not re.fullmatch(r"[\da-fA-F]{4}", key) or key in flags:
                    raise ValueError(f"Invalid preference flag: {row[0]}")
                flags[key] = value
        result["preference_flags"] = flags


def read_mac_summary(lines: Lines, result: BindingReport) -> bool:
    """Read the per-VLAN summary before each group of MAC bindings."""
    row = lines.take(
        rf"macDB has ({NUMBER}) entries for mac ({MAC_ADDRESS}),"
        rf"\s*vlan (\d+), ({NUMBER}) dynamic"
    )
    if not row:
        return False
    summary = MacSummary(mac_address=row[2])
    if row[1].isdecimal():
        summary["entries"] = int(row[1])
    if row[4].isdecimal():
        summary["dynamic"] = int(row[4])
    add(result.setdefault("mac_summaries", {}), row[3], summary, row[0])
    return True


_TABLE = re.compile(r"Binding Table has (\d+) entries, (\d+) dynamic \(limit (\d+)\)")
_VLAN = re.compile(r"vlanDB has (\d+) entries for vlan (\d+), (\d+) dynamic")
_PREFIX = (
    rf"(\S+)\s+({IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:/]+)\s+"
    rf"({MAC_ADDRESS}|any)\s+({INTERFACE_NAME}|any)"
)
_ROW = re.compile(
    _PREFIX + r"\s+(\d+)\s+(\S+)\s+(\S+)\s+([^\s\d]\S*)"
    r"(?:\s+((?:try \d+ )?\d+ \w+(?: try \d+)?(?:\(\d+ \w+\))?"
    r"|\(\d+ \w+\)|try \d+ N/A|\S+))?"
)


def _binding(result: ShowDeviceTrackingDatabaseResult, row: re.Match[str]) -> None:
    code, address, mac, port, vlan, level, age, state, left = row.groups()
    # The interface library expands Et but leaves the single-letter alias intact.
    port = re.sub(r"^E(?=\d)", "Et", port)
    entry = Binding(
        code=code,
        link_layer_address=mac,
        interface=canonical_interface_name(port, os=OS.CISCO_IOSXE),
    )
    filtered = "mac_summaries" in result
    missing = {"n/a", "-", "none"}
    if filtered:
        missing.update({"--", "unknown"})
    if not filtered or present(age):
        entry["age"] = age
    if level.lower() not in missing:
        entry["preference_level"] = level
    if state.lower() not in missing:
        entry["state"] = state
    if left and left.lower() not in missing:
        entry["time_left"] = left.removesuffix(" N/A")
    observations = result["vlans"].setdefault(vlan, {}).setdefault(address, [])
    if filtered and entry in observations:
        raise ValueError(f"Duplicate binding: {row[0]}")
    observations.append(entry)


def _database(output: str, result: ShowDeviceTrackingDatabaseResult) -> None:
    """Keep the released parser's tolerance for extra report annotations."""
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


def _mac_row(lines: Lines, header: str) -> re.Match[str]:
    if port := lines.take(_PREFIX):
        lines.rows.appendleft(port[0] + " " + lines.expect(r".+")[0])
    line = lines.next_line
    if prefix := re.match(_PREFIX + r"\s+(\d+)", line):
        offset = prefix.start(5) - header.index("vlan")
        for label, following in (
            ("prlvl", "age"),
            ("age", "state"),
            ("state", "Time left"),
        ):
            start = offset + header.index(label)
            width = header.index(following) - header.index(label)
            if line[start : start + width] == " " * width:
                line = line[:start] + "-" + line[start + 1 :]
        lines.rows[0] = line
    return lines.expect(_ROW.pattern)


def _mac_bindings(output: str, result: ShowDeviceTrackingDatabaseResult) -> None:
    """Read the compact or aligned MAC report, including each VLAN summary."""
    lines = report_lines(
        output,
        rf"show device-tracking data(?:base)? mac {MAC_ADDRESS}",
    )
    read_legend(lines, result)
    header = lines.expect(
        r"Network Layer Address\s+Link Layer Address\s+Interface\s+"
        r"vlan(?:/bd)?\s+prlvl\s+age\s+state\s+Time left"
    )
    while lines.next_line:
        if read_mac_summary(lines, result):
            continue
        _binding(result, _mac_row(lines, header[0]))


@register(
    OS.CISCO_IOSXE,
    rf"show device-tracking database mac (?P<mac>{MAC_ADDRESS})",
    doc_template="show device-tracking database mac <mac>",
)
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
        if re.search(r"(?m)^\s*macDB has ", output):
            _mac_bindings(output, result)
        else:
            _database(output, result)
        if not result["vlans"]:
            raise ValueError("Missing device tracking bindings")
        return result
