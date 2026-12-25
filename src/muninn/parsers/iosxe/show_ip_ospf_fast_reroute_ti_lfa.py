"""Parser for 'show ip ospf fast-reroute ti-lfa' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import (
    check_key,
    join_wrapped,
    processes,
    reported,
    table_rows,
    table_values,
)
from muninn.registry import register
from muninn.schema import AreaId, InterfaceName, OspfProcessId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_fast_reroute_ti_lfa import (
        ShowIpOspfFastRerouteTiLfaResultWithNulls,
    )


class ObjectState(TypedDict):
    """Status columns for an OSPF object, including any inactive qualifier."""

    ipfrr_enabled: NotRequired[str]
    sr_enabled: NotRequired[str]
    ti_lfa_configured: NotRequired[str]
    ti_lfa_enabled: NotRequired[str]


class AreaEntry(TypedDict):
    """TI-LFA state for an area and its interfaces."""

    state: ObjectState
    interfaces: NotRequired[dict[InterfaceName, ObjectState]]


class ProcessEntry(TypedDict):
    """TI-LFA state for an OSPF process."""

    router_id: str
    state: ObjectState
    areas: NotRequired[dict[AreaId, AreaEntry]]
    as_external: NotRequired[ObjectState]


class ShowIpOspfFastRerouteTiLfaResult(TypedDict):
    """OSPF TI-LFA status by process."""

    processes: dict[OspfProcessId, ProcessEntry]


_HEADINGS = ("OSPF IPFRR SR TI-LFA TI-LFA", "Object enabled enabled configured enabled")
# The interface column can truncate a long name in the middle of a slot path.
_INTERFACE = r"[A-Za-z-]+\d[\d/.:]*"
_ROW = re.compile(rf"(Process ID \((\d+)\)|Area (\S+)|AS external|{_INTERFACE})\s+")


def _row(line: str, positions: list[int]) -> tuple[re.Match[str], ObjectState]:
    if not (match := _ROW.match(line)):
        raise ValueError(f"Invalid TI-LFA row: {line}")
    ipfrr, sr, configured, enabled = table_values(line, match.end(), positions)
    state: ObjectState = {}
    if reported(ipfrr):
        state["ipfrr_enabled"] = ipfrr
    if reported(sr):
        state["sr_enabled"] = sr
    if reported(configured):
        state["ti_lfa_configured"] = configured
    if reported(enabled):
        state["ti_lfa_enabled"] = enabled
    return match, state


def _process(pid: str, router: str, lines: list[str]) -> ProcessEntry:
    first, *rows = table_rows(lines, *_HEADINGS)
    positions = [m.start() for m in re.finditer(r"enabled|configured", lines[1])]
    header, state = _row(first, positions)
    if header[2] != pid:
        raise ValueError(f"Expected TI-LFA state for process {pid}: {first}")
    process: ProcessEntry = {"router_id": router, "state": state}
    area: AreaEntry | None = None
    for line in join_wrapped(
        rows, re.compile(_INTERFACE), re.compile(r"\S+\s+\S+\s+\S+")
    ):
        match, state = _row(line, positions)
        if match[3]:
            areas = process.setdefault("areas", {})
            check_key(areas, match[3], line)
            area = {"state": state}
            areas[match[3]] = area
        elif match[1] == "AS external":
            check_key(process, "as_external", line)
            process["as_external"] = state
            area = None
        elif area is not None and not match[2]:
            interface = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
            interfaces = area.setdefault("interfaces", {})
            check_key(interfaces, interface, line)
            interfaces[interface] = state
        else:
            raise ValueError(f"Unexpected TI-LFA object: {line}")
    return process


@register(OS.CISCO_IOSXE, "show ip ospf fast-reroute ti-lfa")
class ShowIpOspfFastRerouteTiLfaParser(
    BaseParser[
        ShowIpOspfFastRerouteTiLfaResult, "ShowIpOspfFastRerouteTiLfaResultWithNulls"
    ]
):
    """Parse 'show ip ospf fast-reroute ti-lfa' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfFastRerouteTiLfaResult:
        """Parse the OSPF fast-reroute ti-lfa output."""
        return {
            "processes": {
                pid: _process(pid, router, lines)
                for pid, router, lines in processes(output)
            }
        }
