"""Parse IOS-XE onboard continuous environment logs."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._logging_onboard import Timestamp, table_rows
from muninn.parsers.iosxe.show_logging_onboard_rp_active_environment_detail import (
    _parse_hardware,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_environment_continuous import (
        ShowLoggingOnboardEnvironmentContinuousResultWithNulls,
    )


class HardwareInfo(TypedDict, total=False):
    """Hardware identification columns."""

    vid: str
    pid: str
    tan: str
    serial_no: str


class ContinuousEntry(TypedDict):
    """An environment event and its optional hardware details."""

    date: str
    time: str
    device_name: NotRequired[str]
    ios_version: NotRequired[str]
    fw_version: NotRequired[int | str]
    bios_version: NotRequired[str]
    ram_kb: NotRequired[int]
    event: str
    hardware: NotRequired[HardwareInfo]


class ShowLoggingOnboardEnvironmentContinuousResult(TypedDict):
    """Environment events by timestamp."""

    continuous: dict[Timestamp, ContinuousEntry]


_HEADER = (
    "MM/DD/YYYY HH:MM:SS Device Name        IOS Version F/W Ver BIOSVer RAM(KB) Event"
)
_FW = _HEADER.index("F/W")
_BIOS = _HEADER.index("BIOSVer")
_EVENT = re.compile(
    r"(\d{2}/\d{2}/\d{4}) (\d{2}:\d{2}:\d{2})\s+"
    rf"(?:(\S+):\s+)?(.+?)\s+({NUMBER})\s+(\S+)"
)


def _entry(row: re.Match[str]) -> ContinuousEntry:
    date, time, name, versions, ram, event = row.groups()
    entry = ContinuousEntry(date=date, time=time, event=event)
    if name and not is_unset(name):
        entry["device_name"] = name
    if not is_unset(ram):
        entry["ram_kb"] = int(ram)

    # A stack cable has a port label under F/W Ver and no BIOS version.
    # Slice sparse rows before splitting so a blank version cannot shift the next.
    cells = re.findall(CELL, versions)
    if len(cells) < 3:
        padded = " " * row.start(4) + versions
        cells = [
            padded[:_FW].strip(),
            padded[_FW:_BIOS].strip(),
            padded[_BIOS:].strip(),
        ]
    if len(cells) != 3 or any(" " in cell and not is_unset(cell) for cell in cells):
        raise ValueError(f"Invalid environment versions: {row[0]}")
    ios, fw, bios = cells
    if not is_unset(ios):
        entry["ios_version"] = ios
    if not is_unset(fw):
        entry["fw_version"] = int(fw) if fw.isdecimal() else fw
    if not is_unset(bios):
        entry["bios_version"] = bios
    return entry


def _hardware(line: str) -> HardwareInfo:
    if not line.startswith(" " * 20):
        raise ValueError(f"Invalid environment hardware row: {line}")
    fields = _parse_hardware(line.strip())
    if fields is None:
        raise ValueError(f"Invalid environment hardware row: {line}")
    return cast(
        HardwareInfo,
        {key: value for key, value in fields.items() if not is_unset(str(value))},
    )


@register(
    OS.CISCO_IOSXE,
    r"show logging onboard switch (?P<switch>\S+) environment continuous",
    doc_template="show logging onboard switch <switch> environment continuous",
)
@register(
    OS.CISCO_IOSXE,
    r"show logging onboard rp (?P<mode>\S+) environment continuous",
    doc_template="show logging onboard rp <mode> environment continuous",
)
class ShowLoggingOnboardEnvironmentContinuousParser(
    BaseParser[
        ShowLoggingOnboardEnvironmentContinuousResult,
        "ShowLoggingOnboardEnvironmentContinuousResultWithNulls",
    ]
):
    """Read standalone continuous logs including stack cables and fans."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ENVIRONMENT, ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardEnvironmentContinuousResult:
        """Attach each hardware row to the immediately preceding event."""
        rows = table_rows(
            output,
            "ENVIRONMENT CONTINUOUS INFORMATION",
            " ".join(_HEADER.split()),
            "VID PID TAN Serial No",
            aligned=True,
        )
        continuous: dict[str, ContinuousEntry] = {}
        entry = None
        for line in rows:
            if row := _EVENT.fullmatch(line):
                entry = _entry(row)
                add(continuous, f"{row[1]} {row[2]}", entry, line)
            elif entry is not None:
                entry["hardware"] = _hardware(line)
                entry = None
            else:
                raise ValueError(f"Invalid continuous environment row: {line}")
        return {"continuous": continuous}
