"""Parser for 'show module' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_module_submodule import (
    ShowModuleSubmoduleParser,
    SubmoduleDetails,
    SubmoduleName,
)
from muninn.registry import register
from muninn.schema import ModuleNumber, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_module import ShowModuleResultWithNulls


class ModuleEntry(TypedDict):
    """Schema for a single module entry."""

    ports: NotRequired[int]
    card_type: NotRequired[str]
    model: NotRequired[str]
    serial: NotRequired[str]
    mac_address: NotRequired[str]
    hw: NotRequired[str]
    fw: NotRequired[str]
    sw: NotRequired[str]
    status: NotRequired[str]
    redundancy_role: NotRequired[str]
    operating_redundancy_mode: NotRequired[str]
    configured_redundancy_mode: NotRequired[str]
    redundancy_status: NotRequired[str]
    submodules: NotRequired[dict[SubmoduleName, SubmoduleDetails]]
    online_diag_status: NotRequired[str]


class ChassisInfo(TypedDict):
    """Schema for chassis MAC address range information."""

    number_of_mac_addresses: int
    mac_address_lower: str
    mac_address_upper: str


class SwitchEntry(TypedDict):
    """Schema for one switch in a virtual switch pair."""

    role: NotRequired[str]
    chassis_type: NotRequired[str]
    modules: dict[ModuleNumber, ModuleEntry]
    chassis: NotRequired[ChassisInfo]


class ShowModuleResult(TypedDict):
    """Schema for 'show module' parsed output."""

    chassis_type: NotRequired[str]
    modules: NotRequired[dict[ModuleNumber, ModuleEntry]]
    chassis: NotRequired[ChassisInfo]
    switches: NotRequired[dict[SwitchNumber, SwitchEntry]]


_HEADINGS = (
    ("card", re.compile(r"Mod\s+Ports\s+Card Type\b")),
    ("switch", re.compile(r"Switch\s+Ports\s+Model\b")),
    ("mac", re.compile(r"M(?:od)?\s+MAC addresses\b")),
    ("redundancy", re.compile(r"Mod\s+Redundancy role\b.*Configured", re.I)),
    ("redundancy_status", re.compile(r"Mod\s+Redundancy role\b", re.I)),
    ("submodule", re.compile(r"Mod\s+Sub-Module\b")),
    ("diag", re.compile(r"Mod\s+Online Diag Status\b")),
)

# Fixed switches report inventory and versions in one row, without Card Type.
_SWITCH_ROW = re.compile(
    r"^(?P<mod>\d+)\s+(?P<ports>\d+)\s+(?P<model>\S+)\s+(?P<serial>\S+)\s+"
    r"(?P<mac_address>\w{4}\.\w{4}\.\w{4})\s+(?P<hw>\S+)\s+(?P<sw>\S+)$"
)

_CARD_ROWS = (
    # A long card type leaves one space before the model.
    re.compile(
        r"^(?P<mod>\d+)\s+(?P<ports>\d+)\s+(?P<card_type>\S.*?)\s+"
        r"(?P<model>[^\s-]+-\S+)\s{2,}(?P<serial>\S+)$"
    ),
    re.compile(
        r"^(?P<mod>\d+)\s+(?P<ports>\d+)\s+(?P<card_type>\S.*?)\s{2,}"
        r"(?P<model>\S+)(?:\s+(?P<serial>\S+))?$"
    ),
    # A slot without a readable card.
    re.compile(r"^(?P<mod>\d+)\s+(?:(?P<ports>\d+)\s+)?(?P<card_type>\D.*)$"),
)

_MAC = r"\w{4}\.\w{4}\.\w{4}"
_MAC_ROW = re.compile(
    rf"^(?P<mod>\d+)\s+(?:(?P<mac_address>{_MAC}\s+to\s+{_MAC})\s+|[Uu]nknown\s+)?"
    r"(?P<rest>\S.*)$"
)
_VERSION = re.compile(r"\S+(?: \[\S+\])?")
# Cells can be blank, so the number of values tells which columns are filled.
_VERSION_FIELDS = {
    4: ("hw", "fw", "sw", "status"),
    3: ("fw", "sw", "status"),
    2: ("hw", "status"),
}

_REDUNDANCY_FIELDS = {
    "redundancy": (
        "redundancy_role",
        "operating_redundancy_mode",
        "configured_redundancy_mode",
        "redundancy_status",
    ),
    "redundancy_status": (
        "redundancy_role",
        "operating_redundancy_mode",
        "redundancy_status",
    ),
}

_CHASSIS_MAC = re.compile(
    r"^Chassis(?:\s+(?P<switch>\d+))?\s+MAC\s+address\s+range:\s+"
    r"(?P<count>\d+)\s+addresses\s+from\s+(?P<lower>\S+)\s+to\s+(?P<upper>\S+)$",
    re.IGNORECASE,
)
_CHASSIS_TYPE = re.compile(r"^Chassis\s+Type\s*:\s+(?P<chassis_type>\S+)$")
_SWITCH_HEADING = re.compile(
    r"^Switch Number:?\s+(?P<switch>\d+)(?:\s+Role:\s+(?P<role>\S.*))?$"
)

_PLACEHOLDERS = frozenset({"--", "N/A", "unknown", "Unknown", "unkn"})


def _card_values(line: str) -> dict[str, str | None] | None:
    for pattern in _CARD_ROWS:
        if match := pattern.match(line):
            return match.groupdict()
    return None


def _mac_values(line: str) -> dict[str, str | None] | None:
    match = _MAC_ROW.match(line)
    versions = _VERSION.findall(match["rest"]) if match else []
    if not match or len(versions) not in _VERSION_FIELDS:
        return None
    fields = _VERSION_FIELDS[len(versions)]
    return {
        "mod": match["mod"],
        "mac_address": match["mac_address"],
        **dict(zip(fields, versions, strict=True)),
    }


def _redundancy_values(section: str, line: str) -> dict[str, str | None] | None:
    mod, *values = re.split(r"\s{2,}", line)
    fields = _REDUNDANCY_FIELDS[section]
    if not 2 <= len(values) <= len(fields):
        return None
    return {"mod": mod, **dict(zip(fields, values, strict=False))}


def _row_values(section: str, line: str) -> dict[str, str | None] | None:
    """Read one table row, or return None when it doesn't match its table."""
    if section == "card":
        return _card_values(line)
    if section == "mac":
        return _mac_values(line)
    if section in _REDUNDANCY_FIELDS:
        return _redundancy_values(section, line)
    if section == "diag":
        mod, _, status = line.partition(" ")
        return {"mod": mod, "online_diag_status": status.strip()} if status else None
    match = _SWITCH_ROW.match(line)
    return match.groupdict() if match else None


def _add_submodule(line: str, modules: dict[str, ModuleEntry]) -> bool:
    match = ShowModuleSubmoduleParser._ROW_PATTERN.match(line)
    if not match:
        return False
    submodules = modules.setdefault(match["mod"], {}).setdefault("submodules", {})
    submodules[match["sub_module"]] = {
        "model": match["model"],
        "serial": match["serial"],
        "hw_ver": match["hw_ver"],
        "status": match["status"],
    }
    return True


def _add_row(section: str, line: str, modules: dict[str, ModuleEntry]) -> None:
    """Add one table row to its module."""
    if section == "submodule":
        found = _add_submodule(line, modules)
    elif found := (values := _row_values(section, line)) is not None:
        entry = cast(dict[str, object], modules.setdefault(str(values.pop("mod")), {}))
        for field, value in values.items():
            if value and value not in _PLACEHOLDERS:
                entry[field] = int(value) if field == "ports" else value
    if not found:
        msg = f"Invalid module row: {line}"
        raise ValueError(msg)


def _add_detail(
    line: str, result: ShowModuleResult, target: ShowModuleResult | SwitchEntry
) -> None:
    """Add a chassis line to the switch it belongs to."""
    if match := _CHASSIS_TYPE.match(line):
        target["chassis_type"] = match["chassis_type"]
    elif match := _CHASSIS_MAC.match(line):
        owner = result.get("switches", {}).get(match["switch"] or "", result)
        owner["chassis"] = {
            "number_of_mac_addresses": int(match["count"]),
            "mac_address_lower": match["lower"],
            "mac_address_upper": match["upper"],
        }


def _add_switch(match: re.Match[str], result: ShowModuleResult) -> SwitchEntry:
    entry: SwitchEntry = {"modules": {}}
    if match["role"]:
        entry["role"] = match["role"]
    result.setdefault("switches", {})[match["switch"]] = entry
    return entry


@register(OS.CISCO_IOSXE, "show module")
@register(OS.CISCO_IOS, "show module")
class ShowModuleParser(BaseParser[ShowModuleResult, "ShowModuleResultWithNulls"]):
    """Parser for 'show module' command.

    Example output::

        Chassis Type: C9606R
        Mod Ports Card Type               Model       Serial No.
        1   48   48-Port 10GE / 25GE      C9600-LC-48YL CAT2431
        3   0    Supervisor 1 Module      C9600-SUP-1   FDO2426
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.INVENTORY,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowModuleResult:
        """Parse 'show module' output.

        Args:
            output: Raw CLI output from 'show module' command.

        Returns:
            Modules keyed by number, under their switch when the CLI prints one.

        Raises:
            ValueError: If a row can't be read or no module entries are found.
        """
        result: ShowModuleResult = {}
        target: ShowModuleResult | SwitchEntry = result
        section: str | None = None
        for raw in output.splitlines():
            line = raw.strip()
            if match := _SWITCH_HEADING.match(line):
                target, section = _add_switch(match, result), None
            elif section and line[:1].isdigit():
                _add_row(section, line, target.setdefault("modules", {}))
            elif line.strip("-+ "):
                section = next((n for n, p in _HEADINGS if p.match(line)), None)
                _add_detail(line, result, target)

        parsed = [result, *result.get("switches", {}).values()]
        if not any(entry.get("modules") for entry in parsed):
            msg = "No module entries found in output"
            raise ValueError(msg)
        return result
