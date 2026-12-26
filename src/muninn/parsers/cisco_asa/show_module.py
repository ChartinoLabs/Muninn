"""Parse Cisco ASA ``show module``."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.registry import register
from muninn.schema import ModuleNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_module import ShowModuleResultWithNulls


class ModuleEntry(TypedDict, total=False):
    """Columns joined across module tables."""

    card_type: str
    model: str
    serial_number: str
    mac_address_start: str
    mac_address_end: str
    hw_version: str
    fw_version: str
    sw_version: str
    application_name: str
    application_status: str
    application_version: str
    status: str
    data_plane_status: str
    compatibility: NotRequired[str]
    license_name: str
    license_status: str
    time_remaining: str


class ShowModuleResult(TypedDict):
    """Hardware and service modules."""

    modules: dict[ModuleNumber, ModuleEntry]


_TABLES = {
    "Mod Card Type Model Serial No.": ("card_type", "model", "serial_number"),
    "Mod MAC Address Range Hw Version Fw Version Sw Version": (
        "mac_range",
        "hw_version",
        "fw_version",
        "sw_version",
    ),
    "Mod SSM Application Name Status SSM Application Version": (
        "application_name",
        "application_status",
        "application_version",
    ),
    "Mod Status Data Plane Status Compatibility": (
        "status",
        "data_plane_status",
        "compatibility",
    ),
    "Mod License Name License Status Time Remaining": (
        "license_name",
        "license_status",
        "time_remaining",
    ),
}


def _offsets(divider: str, fields: tuple[str, ...]) -> list[int]:
    offsets = [m.start() for m in re.finditer(r"-+", divider)]
    if len(offsets) != len(fields) + 1 or not re.fullmatch(r"[- ]+", divider):
        raise ValueError(f"Invalid module divider: {divider}")
    return offsets


def _columns(line: str, offsets: list[int], fields: tuple[str, ...]) -> dict[str, str]:
    row = {
        k: line[a:b].strip()
        for k, a, b in zip(
            ("module", *fields), offsets, [*offsets[1:], None], strict=True
        )
    }
    # A value cannot straddle the space between fixed-width columns.
    if any(line[i - 1 : i].strip() for i in offsets[1:]):
        raise ValueError(f"Misaligned module row: {line}")
    if (
        not any(row[key] for key in fields)
        or is_placeholder(row["module"])
        or not re.fullmatch(r"\S+", row["module"])
    ):
        raise ValueError(f"Invalid module row: {line}")
    if not is_placeholder(mac := row.pop("mac_range", "")):
        if not (m := re.fullmatch(r"(\S+) to (\S+)", mac)):
            raise ValueError(f"Invalid module MAC range: {line}")
        row.update(mac_address_start=m[1], mac_address_end=m[2])
    if "serial_number" in row and not (row["model"] or row["serial_number"]):
        raise ValueError(f"Incomplete module row: {line}")
    return {
        k: v for k, v in row.items() if not is_placeholder(v) and v != "Not Applicable"
    }


@register(OS.CISCO_ASA, "show module")
class ShowModuleParser(BaseParser[ShowModuleResult, "ShowModuleResultWithNulls"]):
    """Parser for Cisco ASA ``show module``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    @classmethod
    def parse(cls, output: str) -> ShowModuleResult:
        """Parse ``show module`` CLI output."""
        modules: dict[str, ModuleEntry] = {}
        rows = iter(cli_lines(output, aligned=True))
        fields = ()
        offsets = []
        seen: set[str] = set()
        for line in rows:
            if header := _TABLES.get(" ".join(line.split())):
                fields = header
                offsets = _offsets(next(rows, ""), fields)
                seen.clear()
                continue
            if not fields:
                raise ValueError(f"Missing module header: {line}")
            row = _columns(line, offsets, fields)
            number = row.pop("module")
            if fields[0] != "card_type" and number not in modules:
                raise ValueError(f"Unknown module: {line}")
            module = modules.setdefault(number, ModuleEntry())
            if number in seen or module.keys() & row.keys():
                raise ValueError(f"Repeated module: {line}")
            seen.add(number)
            cast(dict, module).update(row)
        if not modules:
            raise ValueError("No modules found")
        return {"modules": modules}
