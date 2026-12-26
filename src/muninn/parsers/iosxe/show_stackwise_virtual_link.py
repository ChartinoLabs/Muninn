"""Parser for 'show stackwise-virtual link' command on IOS-XE."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.parsers.iosxe._fields import add
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SwitchNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_stackwise_virtual_link import (
        ShowStackwiseVirtualLinkResultWithNulls,
    )


class SVLLinkPortStatus(TypedDict):
    """Link and protocol status for one port on an SVL."""

    link_status: NotRequired[str]
    protocol_status: NotRequired[str]


class SVLLinkSwitchEntry(TypedDict):
    """SVL link rows for one switch."""

    svl: str
    ports: dict[InterfaceName, SVLLinkPortStatus]


class ShowStackwiseVirtualLinkResult(TypedDict):
    """Schema for 'show stackwise-virtual link' parsed output."""

    switches: dict[SwitchNumber, SVLLinkSwitchEntry]


_HEADER = re.compile(
    r"^Switch\s+SVL\s+Ports",
    re.IGNORECASE,
)


def _skip_link_line(stripped: str, *, per_switch: bool) -> bool:
    if per_switch:
        return bool(
            SEPARATOR_DASH_SPACE_RE.fullmatch(stripped)
            or _LEGEND.fullmatch(stripped)
            or " ".join(stripped.split())
            in {
                "Stackwise Virtual Link(SVL) Information:",
                "Flags:",
                "Link Status",
                "Protocol Status",
                "Switch SVL Ports Link-Status Protocol-Status",
            }
        )
    if stripped.startswith("---"):
        return True
    if _HEADER.match(stripped):
        return True
    has_both = "Link-Status" in stripped and "Protocol-Status" in stripped
    if has_both:
        return True
    if stripped.startswith("Flags:") or stripped.startswith("Link Status"):
        return True
    if stripped.startswith("U-Up") or stripped.startswith("s-Suspended"):
        return True
    return stripped.startswith("Stackwise Virtual Link(SVL) Information")


_ROW = re.compile(r"(?:(\d+)\s+(\d+)\s+)?(\S+)\s+(\S+)(?:\s+(\S+))?")
_LEGEND = re.compile(r"[A-Za-z]-\S+(?:\s+[A-Za-z]-\S+)*")


def _link_rows(lines: list[str], *, per_switch: bool) -> Iterator[re.Match[str]]:
    started = False
    for raw in lines:
        line = raw.strip()
        if _skip_link_line(line, per_switch=per_switch):
            continue
        match = _ROW.fullmatch(line)
        if not match or (not match[1] and not (started and raw[0].isspace())):
            if per_switch:
                raise ValueError(f"Invalid SVL row: {line}")
            continue
        if per_switch and not INTERFACE_NAME_RE.fullmatch(match[3]):
            raise ValueError(f"Invalid SVL port: {line}")
        # Preserve the released parser's handling of incomplete lines.
        if per_switch or match[5]:
            started = True
            yield match


def _port_status(link: str, protocol: str | None) -> SVLLinkPortStatus:
    status = SVLLinkPortStatus()
    if not is_unset(link):
        status["link_status"] = link
    if protocol and not is_unset(protocol):
        status["protocol_status"] = protocol
    return status


def _parse_link_table(
    lines: list[str], *, per_switch: bool
) -> dict[str, SVLLinkSwitchEntry]:
    switches: dict[str, SVLLinkSwitchEntry] = {}
    current = None
    for match in _link_rows(lines, per_switch=per_switch):
        switch, svl, port, link, protocol = match.groups()
        line = match[0]
        if switch:
            current = switches.setdefault(switch, SVLLinkSwitchEntry(svl=svl, ports={}))
            if per_switch and current["svl"] != svl:
                raise ValueError(f"Conflicting SVL for switch: {line}")
        if current is None:
            raise ValueError(f"Link row before a switch: {line}")
        name = canonical_interface_name(port, os=OS.CISCO_IOSXE)
        if per_switch:
            add(current["ports"], name, _port_status(link, protocol), line)
        else:
            current["ports"][name] = SVLLinkPortStatus(
                link_status=link, protocol_status=protocol
            )

    return switches


@register(
    OS.CISCO_IOSXE,
    r"show stackwise-virtual switch (?P<switch>\d+) link",
    doc_template="show stackwise-virtual switch <switch> link",
)
@register(OS.CISCO_IOSXE, "show stackwise-virtual link")
class ShowStackwiseVirtualLinkParser(
    BaseParser[
        ShowStackwiseVirtualLinkResult, "ShowStackwiseVirtualLinkResultWithNulls"
    ],
):
    """Parser for 'show stackwise-virtual link' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowStackwiseVirtualLinkResult:
        """Parse 'show stackwise-virtual link' output."""
        lines = output_lines(output, r"stackwise-virtual (?:switch \d+ )?link")
        # Without an echo the layouts overlap. Keep the unfiltered parser's
        # tolerance for lines it has always skipped.
        per_switch = re.match(
            r"(?:[\w.-]+[#>]\s*)?show stackwise-virtual switch \d+ link\s*$",
            output.lstrip(),
            re.I | re.M,
        )
        switches = _parse_link_table(lines, per_switch=bool(per_switch))
        if not switches:
            msg = "No SVL link data found in output"
            raise ValueError(msg)

        return ShowStackwiseVirtualLinkResult(switches=switches)
