"""Parse IOS-XE show ip pim interface df."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import aligned_row, content_lines, unset
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_interface_df import (
        ShowIpPimInterfaceDfResultWithNulls,
    )

RpAddress = Annotated[str, SchemaDoc("Rendezvous point address.")]


class Election(TypedDict, total=False):
    """Designated forwarder for a rendezvous point."""

    df_winner: str
    local_df: bool
    metric: int
    uptime: str


class ShowIpPimInterfaceDfResult(TypedDict):
    """Designated forwarder elections by interface and RP."""

    interfaces: dict[InterfaceName, dict[RpAddress, Election]]


_ROW = re.compile(rf"(?:({INTERFACE_NAME}) )?({IPV4_ADDRESS}) (\*?)(\S+) (\S+) (\S+)")


def _election(match: re.Match[str]) -> Election:
    _, _, marker, winner, metric, uptime = match.groups()
    entry = Election()
    if not unset(winner):
        entry["df_winner"] = winner
    if marker:
        entry["local_df"] = True
    if not unset(metric):
        if not metric.isdecimal():
            raise ValueError(f"Invalid DF metric: {match[0]}")
        entry["metric"] = int(metric)
    if not unset(uptime):
        entry["uptime"] = uptime
    return entry


def _rows(output: str) -> Iterator[re.Match[str]]:
    lines = content_lines(output, aligned=True)
    if lines and lines[0].strip() == "* implies this system is the DF":
        lines.pop(0)
    if (
        not lines
        or " ".join(lines[0].split()) != "Interface RP DF Winner Metric Uptime"
    ):
        raise ValueError(f"Missing PIM DF heading: {output}")
    header = lines.pop(0)
    # The local marker occupies the space just before the DF winner.
    offsets = [
        0,
        header.index("RP"),
        header.index("DF") - 1,
        header.index("Metric"),
        header.index("Uptime"),
    ]
    wrapped = None
    for raw in lines:
        line = " ".join(raw.split())
        if not wrapped and re.fullmatch(INTERFACE_NAME, line):
            wrapped = line
            continue
        match = _ROW.fullmatch(line) or _ROW.fullmatch(aligned_row(raw, offsets))
        if not match or (wrapped and match[1]):
            raise ValueError(f"Invalid PIM DF row: {wrapped or ''} {raw}")
        if wrapped:
            match = _ROW.fullmatch(f"{wrapped} {match[0]}")
            if not match:
                raise ValueError(f"Invalid PIM DF row: {wrapped} {raw}")
            wrapped = None
        yield match
    if wrapped:
        raise ValueError(f"Incomplete PIM DF row: {wrapped}")


@register(
    OS.CISCO_IOSXE,
    rf"show ip pim vrf (?P<vrf>{VRF_ARGUMENT}) interface df",
    doc_template="show ip pim vrf <vrf> interface df",
)
@register(OS.CISCO_IOSXE, "show ip pim interface df")
class ShowIpPimInterfaceDfParser(
    BaseParser[ShowIpPimInterfaceDfResult, "ShowIpPimInterfaceDfResultWithNulls"]
):
    """Parse PIM designated forwarder elections."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimInterfaceDfResult:
        """Associate continuation rows with their preceding interface."""
        interfaces: dict[str, dict[str, Election]] = {}
        name = None
        for match in _rows(output):
            if match[1]:
                name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
            if not name:
                raise ValueError(f"Missing PIM DF interface: {match[0]}")
            elections = interfaces.setdefault(name, {})
            if match[2] in elections:
                raise ValueError(f"Duplicate PIM DF row: {match[0]}")
            elections[match[2]] = _election(match)
        if not interfaces:
            raise ValueError("No PIM designated forwarders found")
        return {"interfaces": interfaces}
