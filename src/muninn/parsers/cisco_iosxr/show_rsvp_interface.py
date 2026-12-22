"""Parse IOS-XR show rsvp interface."""

import re
from decimal import Decimal
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rsvp_interface import (
        ShowRsvpInterfaceResultWithNulls,
    )


class Bandwidth(TypedDict):
    """Interface bandwidth figures in bits per second."""

    max_bw_bps: int
    max_flow_bps: int
    allocated_bps: int
    allocated_percent: int
    max_sub_bps: int


ShowRsvpInterfaceResult = dict[InterfaceName, Bandwidth]


def _bps(token: str) -> int:
    units = {"K": 1000, "M": 10**6, "G": 10**9, "T": 10**12}
    suffix = token[-1].upper()
    if suffix in units:
        return int(Decimal(token[:-1]) * units[suffix])
    return int(token)


_ROW = re.compile(r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*\(\s*(\d+)%\)\s+(\S+)")


@register(OS.CISCO_IOSXR, "show rsvp interface")
class ShowRsvpInterfaceParser(
    BaseParser[ShowRsvpInterfaceResult, "ShowRsvpInterfaceResultWithNulls"]
):
    """Parse RSVP bandwidth limits and utilization by interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowRsvpInterfaceResult:
        """Return RSVP bandwidth limits and utilization by interface."""
        result: ShowRsvpInterfaceResult = {}
        for line in output.splitlines():
            match = _ROW.fullmatch(line.strip())
            if not match:
                continue
            interface, bw, flow, used, percent, sub = match.groups()
            name = canonical_interface_name(interface, os=OS.CISCO_IOSXR)
            if name in result:
                msg = "Duplicate RSVP interface"
                raise ValueError(msg)
            result[name] = Bandwidth(
                max_bw_bps=_bps(bw),
                max_flow_bps=_bps(flow),
                allocated_bps=_bps(used),
                allocated_percent=int(percent),
                max_sub_bps=_bps(sub),
            )
        if not result:
            msg = "No RSVP bandwidth limits and utilization by interface found"
            raise ValueError(msg)
        return result
