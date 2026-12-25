"""Parse IOS-XE show env rps output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._switching import columns, reported
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_env_rps import ShowEnvRpsResultWithNulls


class RedundantPowerSupply(TypedDict):
    """Redundant power supply status."""

    status: str
    rps_name: NotRequired[str]
    rps_serial: NotRequired[str]
    rps_port: NotRequired[str]


class ShowEnvRpsResult(TypedDict):
    """RPS status by switch number."""

    switches: dict[SwitchNumber, RedundantPowerSupply]


def _supply(line: str, starts: tuple[int, ...]) -> RedundantPowerSupply:
    status = line[starts[0] : starts[1]].strip()
    if not status:
        raise ValueError(f"Missing RPS status: {line}")
    entry = RedundantPowerSupply(status=status)
    name, serial, port = columns(" " * starts[1] + line[starts[1] :], starts[1:])
    if reported(name) and name != "<>":
        entry["rps_name"] = name
    if reported(serial):
        entry["rps_serial"] = serial
    if reported(port):
        entry["rps_port"] = port
    return entry


@register(OS.CISCO_IOSXE, "show env rps")
class ShowEnvRpsParser(BaseParser[ShowEnvRpsResult, "ShowEnvRpsResultWithNulls"]):
    """Parse show env rps output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> ShowEnvRpsResult:
        """Extract the reported values."""
        switches: dict[str, RedundantPowerSupply] = {}
        header = "SW Status RPS Name RPS Serial# RPS Port#"
        rows = cli_lines(output, aligned=True)
        if not rows or " ".join(rows[0].split()) != header:
            raise ValueError("Missing RPS heading")
        starts = tuple(m.start() for m in re.finditer(r"Status|RPS", rows[0]))
        for line in rows[1:]:
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            number = line[: starts[0]].strip()
            if not number.isdecimal():
                raise ValueError(f"Invalid RPS row: {line}")
            add(switches, number, _supply(line, starts), line)
        if not switches:
            raise ValueError("Missing RPS status")
        return {"switches": switches}
