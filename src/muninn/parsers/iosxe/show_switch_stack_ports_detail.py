"""Parse IOS-XE show switch stack-ports detail output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines
from muninn.parsers.iosxe._switching import reported
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

from .show_switch_stack_ports_summary import StackPortNumber

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_switch_stack_ports_detail import (
        ShowSwitchStackPortsDetailResultWithNulls,
    )


class CrcErrors(TypedDict, total=False):
    """Stack link error counts."""

    data_crc: int
    ringword_crc: int
    inv_ring_word: int
    pcs_code_word: int


class StackPort(TypedDict):
    """Stack link state, rates, and counters."""

    status: str
    in_loopback: str
    cable_length_cm: NotRequired[int]
    neighbor: NotRequired[int]
    link_ok: NotRequired[str]
    sync_ok: NotRequired[str]
    link_active: NotRequired[str]
    link_ok_changes: NotRequired[int]
    five_minute_input_bytes_per_second: NotRequired[int]
    five_minute_output_bytes_per_second: NotRequired[int]
    bytes_input: NotRequired[int]
    bytes_output: NotRequired[int]
    crc_errors: NotRequired[CrcErrors]


class ShowSwitchStackPortsDetailResult(TypedDict):
    """Stack links by switch and port."""

    switches: dict[SwitchNumber, dict[StackPortNumber, StackPort]]


def _counters(lines: Lines, port: StackPort) -> None:
    if (value := lines.number(r"Five minute input rate\s+(.+) bytes/sec")) is not None:
        port["five_minute_input_bytes_per_second"] = value
    if (value := lines.number(r"Five minute output rate\s+(.+) bytes/sec")) is not None:
        port["five_minute_output_bytes_per_second"] = value
    if (value := lines.number(r"(.+) bytes input")) is not None:
        port["bytes_input"] = value
    if (value := lines.number(r"(.+) bytes output")) is not None:
        port["bytes_output"] = value
    if lines.take("CRC Errors"):
        errors = {}
        for label, key in (
            ("Data CRC", "data_crc"),
            ("Ringword CRC", "ringword_crc"),
            ("InvRingWord", "inv_ring_word"),
            ("PcsCodeWord", "pcs_code_word"),
        ):
            if (value := lines.number(rf"{label}\s+(.+)")) is not None:
                errors[key] = value
        if errors:
            port["crc_errors"] = cast(CrcErrors, errors)


def _port(header: re.Match[str], lines: Lines) -> StackPort:
    port = StackPort(status=header[3], in_loopback=header[4])
    if row := lines.take(
        rf"Cable Length (?:(\d+)cm|{PLACEHOLDER}(?:cm)?)\s+Neighbor\s+{NUMBER}"
    ):
        if row[1]:
            port["cable_length_cm"] = int(row[1])
        if row[2]:
            port["neighbor"] = int(row[2])
    if row := lines.take(r"Link Ok (\S+) Sync Ok (\S+) Link Active (\S+)"):
        if reported(row[1]):
            port["link_ok"] = row[1]
        if reported(row[2]):
            port["sync_ok"] = row[2]
        if reported(row[3]):
            port["link_active"] = row[3]
    if (changes := lines.number(r"Changes to LinkOK (.+)")) is not None:
        port["link_ok_changes"] = changes
    _counters(lines, port)
    lines.finish()
    return port


@register(OS.CISCO_IOSXE, "show switch stack-ports detail")
class ShowSwitchStackPortsDetailParser(
    BaseParser[
        ShowSwitchStackPortsDetailResult, "ShowSwitchStackPortsDetailResultWithNulls"
    ]
):
    """Parse show switch stack-ports detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSwitchStackPortsDetailResult:
        """Extract the reported values."""
        switches: dict[str, dict[str, StackPort]] = {}
        for header, rows in blocks(
            cli_lines(output), r"(\d+)/(\d+) is (.+) Loopback (\S+)"
        ):
            entry = _port(header, Lines.from_rows(rows))
            add(switches.setdefault(header[1], {}), header[2], entry, header[0])
        if not switches:
            raise ValueError("Missing stack ports")
        return {"switches": switches}
