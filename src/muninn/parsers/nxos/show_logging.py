"""NX-OS logging configuration, excluding event history."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_logging import ShowLoggingResultWithNulls

DestinationType = Annotated[
    str, SchemaDoc("Logging destination type, such as `console` or `logfile`.")
]
FacilityName = Annotated[str, SchemaDoc("Logging facility name.")]


class Destination(TypedDict):
    """Logging state and optional severity for one destination type."""

    state: str
    severity: NotRequired[str]


class ShowLoggingResult(TypedDict, total=False):
    """Global options, destinations and effective per-facility levels."""

    destinations: dict[DestinationType, Destination]
    timestamp: str
    source_interface: str
    rate_limit: str
    origin_id: str
    rfc: str
    logflash_threshold: int
    logfile_name: str
    logfile_size: int
    facilities: dict[FacilityName, int]


_DESTINATION = re.compile(
    r"Logging (console|monitor|linecard|server|logflash|logfile)\s*:\s*"
    r"(enabled|disabled)(?:\s*\(Severity:\s*(\w+)\))?"
    r"(?:\(threshold percentage:\s*(\d+)\))?"
)
_FILE = re.compile(r"Name - (.+?): Severity - (\S+) Size - (\d+)")


def _option(result: ShowLoggingResult, line: str) -> None:
    """Handle global settings separately from logging destinations."""
    key, _, value = line.partition(":")
    match key.rstrip():
        case "Logging timestamp":
            result["timestamp"] = value.strip()
        case "Logging source-interface":
            result["source_interface"] = value.strip()
        case "Logging rate-limit":
            result["rate_limit"] = value.strip()
        case "Logging origin_id":
            result["origin_id"] = value.strip()
        case "Logging RFC":
            result["rfc"] = value.strip()


def _destination(result: ShowLoggingResult, dest: re.Match[str]) -> None:
    """NX-OS lists each destination type once, even with multiple servers."""
    entry = Destination(state=dest[2])
    if dest[3]:
        entry["severity"] = dest[3]
    if dest[4]:
        result["logflash_threshold"] = int(dest[4])
    destinations = result.setdefault("destinations", {})
    if dest[1] in destinations:
        raise ValueError(f"Duplicate logging destination {dest[1]}")
    destinations[dest[1]] = entry


@register(OS.CISCO_NXOS, "show logging")
class ShowLoggingParser(BaseParser[ShowLoggingResult, "ShowLoggingResultWithNulls"]):
    """Parse the settings before the severity legend and messages."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LOGGING})

    @classmethod
    def parse(cls, output: str) -> ShowLoggingResult:
        """Treat facility names as unique only within the severity table."""
        result: ShowLoggingResult = {}
        table = False
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("0(emergencies)") or re.match(r"^\d{4} ", line):
                break
            if line.startswith("Facility "):
                table = True
            elif table:
                if row := re.fullmatch(r"(\S+)\s+\d+\s+(\d+)", line):
                    facilities = result.setdefault("facilities", {})
                    if row[1] in facilities:
                        raise ValueError(f"Duplicate logging facility {row[1]}")
                    facilities[row[1]] = int(row[2])
            elif dest := _DESTINATION.match(line):
                _destination(result, dest)
            elif (file := _FILE.fullmatch(line)) and "logfile" in result.get(
                "destinations", {}
            ):
                result["logfile_name"] = file[1]
                result["logfile_size"] = int(file[3])
                result["destinations"]["logfile"]["severity"] = file[2]
            else:
                _option(result, line)
        if not result:
            raise ValueError("No logging settings")
        return cast(
            ShowLoggingResult,
            {key: value for key, value in result.items() if value != ""},
        )
