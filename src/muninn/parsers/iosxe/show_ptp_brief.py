"""Parse IOS-XE show ptp brief output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ptp_brief import ShowPtpBriefResultWithNulls


class Port(TypedDict):
    """PTP state on one port."""

    domain: int
    state: str


class ShowPtpBriefResult(TypedDict):
    """Ports by interface."""

    interfaces: dict[InterfaceName, Port]


@register(OS.CISCO_IOSXE, r"show ptp brief")
class ShowPtpBriefParser(BaseParser[ShowPtpBriefResult, "ShowPtpBriefResultWithNulls"]):
    """Parse ptp brief data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowPtpBriefResult:
        """Extract the reported values."""
        ports: dict[str, Port] = {}
        for raw in output.splitlines():
            fields = raw.split()
            if not fields or not INTERFACE_NAME_RE.fullmatch(fields[0]):
                continue
            if "/" not in fields[0] and not (len(fields) > 1 and fields[1].isdecimal()):
                continue
            name, domain, state = fields
            key = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            if key in ports:
                raise ValueError(f"Repeated PTP port {name}")
            ports[key] = Port(domain=int(domain), state=state)
        if not ports:
            raise ValueError("No PTP ports")
        return ShowPtpBriefResult(interfaces=ports)
