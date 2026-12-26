"""Parse IOS-XE show cable-diagnostics tdr interface output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cable_diagnostics_tdr_interface import (
        ShowCableDiagnosticsTdrInterfaceResultWithNulls,
    )

LocalPair = Annotated[str, SchemaDoc("Local cable pair label or pin range.")]


class Pair(TypedDict, total=False):
    """TDR measurement and status for one pair."""

    length_m: int
    tolerance_m: int
    remote_pair: str
    remote_channel: str
    status: str


class Cable(TypedDict):
    """Port speed and pair results."""

    speed: NotRequired[str]
    speed_mbps: NotRequired[int]
    pairs: dict[LocalPair, Pair]


class ShowCableDiagnosticsTdrInterfaceResult(TypedDict):
    """Cable diagnostics and optional test timestamp."""

    last_run: NotRequired[str]
    interfaces: dict[InterfaceName, Cable]


_ROW = re.compile(
    rf"(?:({INTERFACE_NAME})\s+(?:(\S+)\s+)?)?"
    r"(Pair \S+|\d+-\d+)"
    rf"(?:\s+(?:{NUMBER}\s+\+/-\s*{NUMBER}\s*m(?:eters)?|{PLACEHOLDER})"
    r"|[ ]{18,}?)"
    rf"(?:\s+(Pair \S+|\d+-\d+|{PLACEHOLDER}))?(?:\s+(.+))?"
)


def _pair(match: re.Match[str], header: str) -> Pair:
    pair = Pair()
    if match[4]:
        pair["length_m"] = int(match[4])
    if match[5]:
        pair["tolerance_m"] = int(match[5])
    remote, status = match[6], match[7]
    # A blank remote column may precede a status starting with "Unknown".
    if "Pair status" in header and match.start(6) - match.start(3) >= header.index(
        "Pair status"
    ) - header.index("Local pair"):
        remote, status = None, match.string[match.start(6) :]
    if remote and reported(remote):
        if "Remote channel" in header:
            pair["remote_channel"] = remote
        else:
            pair["remote_pair"] = remote
    if status and reported(status):
        pair["status"] = status
    return pair


def _cable(speed: str) -> Cable:
    cable = Cable(pairs={})
    if match := re.fullmatch(r"(\d+)Mbps", speed):
        cable["speed_mbps"] = int(match[1])
    elif reported(speed):
        cable["speed"] = speed
    return cable


@register(
    OS.CISCO_IOSXE,
    rf"show cable tdr interface (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show cable tdr interface <interface>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show cable-diagnostics tdr interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show cable-diagnostics tdr interface <interface>",
)
class ShowCableDiagnosticsTdrInterfaceParser(
    BaseParser[
        ShowCableDiagnosticsTdrInterfaceResult,
        "ShowCableDiagnosticsTdrInterfaceResultWithNulls",
    ]
):
    """Parse show cable-diagnostics tdr interface on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowCableDiagnosticsTdrInterfaceResult:
        """Associate continuation rows with the most recent port."""
        lines = Lines("\n".join(cli_lines(output)))
        result = ShowCableDiagnosticsTdrInterfaceResult(interfaces={})
        if timestamp := lines.value(r"TDR test last run on:\s*(.+)"):
            result["last_run"] = timestamp
        header = lines.expect(
            r"Interface\s+Speed\s+Local pair\s+(?:Cable length\s+"
            r"Remote channel\s+Status"
            r"|Pair length\s+Remote pair\s+Pair status)"
        )
        lines.take(r"[-\s]+")
        cable = None
        while lines.rows:
            line = lines.rows.popleft()
            if re.fullmatch(INTERFACE_NAME, line) and lines.rows:
                line += " " + lines.rows.popleft()
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid TDR row: {line}")
            if match[1]:
                cable = _cable(match[2] or "")
                add(
                    result["interfaces"],
                    canonical_interface_name(match[1], os=OS.CISCO_IOSXE),
                    cable,
                    line,
                )
            if cable is None:
                raise ValueError(f"Missing TDR interface: {line}")
            add(
                cable["pairs"],
                match[3],
                _pair(match, header[0]),
                line,
            )
        if not result["interfaces"]:
            raise ValueError("Missing TDR results")
        return result
