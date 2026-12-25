"""Parser for 'show power inline upoe-plus' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._switching import interface_key, reported
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, ModuleNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_power_inline_upoe_plus import (
        ShowPowerInlineUpoePlusResultWithNulls,
    )


# Null-equivalent values for type, class, and device fields
_NULL_VALUES = frozenset({"n/a", "none", ""})


class ModulePower(TypedDict):
    """Module budget in watts."""

    available_w: float
    used_w: float
    remaining_w: float


class PowerTotals(TypedDict):
    """Reported port count and power totals."""

    count: int
    oper_state: str
    allocated_power_w: float
    utilized_power_w: float


class InterfaceEntry(TypedDict):
    """Schema for a single interface UPoE+ power inline entry."""

    admin_state: str
    oper_state: str
    allocated_power: float
    utilized_power: float
    type: NotRequired[str]
    class_: NotRequired[str]
    device: NotRequired[str]


class ShowPowerInlineUpoePlusResult(TypedDict):
    """Schema for 'show power inline upoe-plus' parsed output."""

    interfaces: dict[InterfaceName, InterfaceEntry]
    modules: NotRequired[dict[ModuleNumber, ModulePower]]
    watts_available: NotRequired[float]
    watts_used: NotRequired[float]
    watts_remaining: NotRequired[float]
    device_ieee_mode: NotRequired[str]
    totals: NotRequired[PowerTotals]


def _normalize_null(value: str) -> str | None:
    """Return None if value is a null-equivalent, otherwise return stripped value."""
    stripped = value.strip()
    if stripped.lower() in _NULL_VALUES:
        return None
    return stripped


# Table row pattern:
#   Gi1/0/3     auto   n/a  off           0.0       0.0       n/a
#   Gi1/0/4     auto   SP   on            4.0       3.8       1       Ieee PD
#   Gi1/0/15    auto   SS   on,on         60.0      10.5      6       Ieee PD
#   Gi1/0/23    auto   DS   on,on         45.4      26.9      3,4     Ieee PD
#   Tw1/0/25    auto   n/a  lldp-shutdown 0.0       0.0       0
_ROW_PATTERN = re.compile(
    r"^(?P<intf>\S+)\s+"
    r"(?P<admin_state>[a-zA-Z]+)\s+"
    r"(?P<type>\S+)\s+"
    r"(?P<oper_state>[\w,\-]+)\s+"
    r"(?P<allocated_power>[\d.]+)\s+"
    r"(?P<utilized_power>[\d.]+)\s+"
    r"(?P<class>[\w,/]+)"
    r"(?:\s+(?P<device>.+))?\s*$"
)


def _is_skip_line(line: str) -> bool:
    """Return True if the line is a header, separator, or blank."""
    if not line:
        return True
    if line.startswith("---") or line.startswith("==="):
        return True
    lower = line.lower()
    if lower.startswith("interface") and "admin" in lower:
        return True
    if lower.startswith("available") or lower.startswith("used"):
        return True
    if "(watts)" in lower:
        return True
    return False


def _build_entry(match: re.Match[str]) -> InterfaceEntry:
    """Build an InterfaceEntry from a regex match."""
    entry: InterfaceEntry = {
        "admin_state": match.group("admin_state").lower(),
        "oper_state": match.group("oper_state"),
        "allocated_power": float(match.group("allocated_power")),
        "utilized_power": float(match.group("utilized_power")),
    }

    type_val = _normalize_null(match.group("type"))
    if type_val is not None:
        entry["type"] = type_val

    class_val = _normalize_null(match.group("class"))
    if class_val is not None:
        entry["class_"] = class_val

    device_raw = match.group("device")
    if device_raw is not None:
        device_val = _normalize_null(device_raw)
        if device_val is not None:
            entry["device"] = device_val

    return entry


_POWER = r"(\d+(?:\.\d+)?)"
_MODULE = re.compile(rf"(\d+)\s+{_POWER}\s+{_POWER}\s+{_POWER}")
_BUDGET = re.compile(
    rf"Available:\s*{_POWER}\(w\)\s+Used:\s*{_POWER}\(w\)\s+Remaining:\s*{_POWER}\(w\)"
)
_TOTALS = re.compile(rf"Totals:\s+(\d+)\s+(\S+)\s+{_POWER}\s+{_POWER}")
_ROW = re.compile(
    rf"({INTERFACE_NAME})\s+(\S+)\s+(?:(\S+)\s+)?(\S+)\s+{_POWER}\s+{_POWER}"
    r"(?:\s+(\S+)(?:\s+(.+))?)?"
)
_HEADINGS = {
    "Module Available Used Remaining",
    "(Watts) (Watts) (Watts)",
    "Codes: DS - Dual Signature device, SS - Single Signature device",
    "SP - Single Pairset device",
    "Interface Admin Type Oper-State Power(Watts) Class Device Name",
    "State Alt-A,B Allocated Utilized Alt-A,B",
}


def _interface(row: re.Match[str], header: str) -> InterfaceEntry:
    entry = InterfaceEntry(
        admin_state=row[2].lower(),
        oper_state=row[4],
        allocated_power=float(row[5]),
        utilized_power=float(row[6]),
    )
    if row[3] and reported(row[3]):
        entry["type"] = row[3]
    class_, device = row[7], row[8]
    # A blank class leaves the device name as the first token after utilized power.
    shift = max(0, row.end(1) + 1 - header.index("Admin"))
    if class_ and row.start(7) >= header.index("Device Name") + shift:
        class_, device = None, row[0][row.start(7) :]
    if class_ and reported(class_):
        entry["class_"] = class_
    if device and reported(device):
        entry["device"] = device
    return entry


def _summary(result: ShowPowerInlineUpoePlusResult, line: str) -> None:
    if row := _MODULE.fullmatch(line):
        module = ModulePower(
            available_w=float(row[2]), used_w=float(row[3]), remaining_w=float(row[4])
        )
        add(result.setdefault("modules", {}), row[1], module, line)
    elif (row := _BUDGET.fullmatch(line)) and "watts_available" not in result:
        result.update(
            watts_available=float(row[1]),
            watts_used=float(row[2]),
            watts_remaining=float(row[3]),
        )
    elif (
        row := re.fullmatch(r"Device IEEE Mode - (.+)", line)
    ) and "device_ieee_mode" not in result:
        result["device_ieee_mode"] = row[1]
    elif (row := _TOTALS.fullmatch(line)) and "totals" not in result:
        result["totals"] = PowerTotals(
            count=int(row[1]),
            oper_state=row[2],
            allocated_power_w=float(row[3]),
            utilized_power_w=float(row[4]),
        )
    else:
        raise ValueError(f"Unexpected UPoE+ row: {line}")


@register(
    OS.CISCO_IOSXE,
    r"show power inline upoe-plus module (?P<module>\d+)",
    doc_template="show power inline upoe-plus module <module>",
)
@register(OS.CISCO_IOSXE, "show power inline upoe-plus")
class ShowPowerInlineUpoePlusParser(
    BaseParser[ShowPowerInlineUpoePlusResult, "ShowPowerInlineUpoePlusResultWithNulls"],
):
    """Parser for 'show power inline upoe-plus' command.

    Example output:
        Gi1/0/4     auto   SP   on            4.0       3.8       1       Ieee PD
        Gi1/0/15    auto   SS   on,on         60.0      10.5      6       Ieee PD
        Gi1/0/23    auto   DS   on,on         45.4      26.9      3,4     Ieee PD
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.POE, ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPowerInlineUpoePlusResult:
        """Parse 'show power inline upoe-plus' output.

        Args:
            output: Raw CLI output from 'show power inline upoe-plus' command.

        Returns:
            Parsed data with interface entries keyed by canonical interface name.

        Raises:
            ValueError: If no interface entries are found in the output.
        """
        header = re.search(
            r"(?m)^[ \t]*Interface\s+Admin\s+Type\s+Oper-State.*Device Name", output
        )
        if not header:
            return cls._legacy(output)
        result = ShowPowerInlineUpoePlusResult(interfaces={})
        interfaces = result["interfaces"]
        output = re.sub(
            rf"(?m)^({INTERFACE_NAME})[ \t]*\r?\n[ \t]{{10,}}", r"\1 ", output
        )
        for line in cli_lines(output):
            if (
                SEPARATOR_DASH_SPACE_RE.fullmatch(line)
                or " ".join(line.split()) in _HEADINGS
            ):
                continue
            if row := _ROW.fullmatch(line):
                interfaces[interface_key(row, interfaces)] = _interface(
                    row, header[0].strip()
                )
            else:
                _summary(result, line)
        if not interfaces:
            raise ValueError("No interface entries found in output")
        return result

    @staticmethod
    def _legacy(output: str) -> ShowPowerInlineUpoePlusResult:
        interfaces: dict[str, InterfaceEntry] = {}

        for line in output.splitlines():
            line = line.strip()
            if _is_skip_line(line):
                continue

            match = _ROW_PATTERN.match(line)
            if match:
                intf_name = canonical_interface_name(
                    match.group("intf"), os=OS.CISCO_IOSXE
                )
                interfaces[intf_name] = _build_entry(match)

        if not interfaces:
            msg = "No interface entries found in output"
            raise ValueError(msg)

        return {"interfaces": interfaces}
