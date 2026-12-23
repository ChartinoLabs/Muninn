"""Parser for 'show mpls l2transport vc' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_mpls_l2transport_vc import (
        ShowMplsL2transportVcResultWithNulls,
    )


VcId = Annotated[str, SchemaDoc("MPLS virtual circuit ID.")]


class VcEntry(TypedDict):
    """Schema for a single MPLS L2 transport virtual circuit entry."""

    local_interface: str
    local_circuit: str
    destination: str
    status: str
    local_label: NotRequired[int]
    remote_label: NotRequired[int]
    output_interface: NotRequired[str]


class ShowMplsL2transportVcResult(TypedDict):
    """Schema for 'show mpls l2transport vc' parsed output."""

    virtual_circuits: dict[VcId, dict[NeighborAddress, VcEntry]]


# Pattern for the tabular row format of show mpls l2transport vc.
# Example lines:
#   Gi0/0/0.100  Ethernet VLAN 100   10.1.1.1   100   UP
#   Fa2/0        HDLC                172.16.0.1  200   DOWN
_ROW_PATTERN = re.compile(
    r"^(?P<local_intf>(?:VFI\s+)?\S+)\s+"
    r"(?P<local_circuit>\S(?:.*\S)?)\s{2,}"
    rf"(?P<dest>{IPV4_ADDRESS})\s+"
    r"(?P<vc_id>\d+)\s+"
    r"(?P<status>\S+)\s*$"
)

# Header line pattern to skip.
_HEADER_PATTERN = re.compile(r"^Local\s+intf", re.IGNORECASE)

# Separator line (dashes).
_SEPARATOR_PATTERN = SEPARATOR_DASH_SPACE_RE


@register(OS.CISCO_IOSXE, "show mpls l2transport vc")
@register(OS.CISCO_IOS, "show mpls l2transport vc")
class ShowMplsL2transportVcParser(
    BaseParser[ShowMplsL2transportVcResult, "ShowMplsL2transportVcResultWithNulls"]
):
    """Parser for 'show mpls l2transport vc' command.

    Example output:
        Local intf     Local circuit              Dest address    VC ID      Status
        -------------  -------------------------- --------------- ---------- ----------
        Gi0/0/0.100    Ethernet VLAN 100          10.1.1.1        100        UP
        Fa2/0          HDLC                       172.16.0.1      200        DOWN
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsL2transportVcResult:
        """Parse 'show mpls l2transport vc' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Virtual circuits keyed by VC ID, then destination address.

        Raises:
            ValueError: If no virtual circuit entries found.
        """
        virtual_circuits: dict[str, dict[str, VcEntry]] = {}

        for line in output.splitlines():
            line = line.strip()
            if not line or line.startswith(("Load for ", "Time source ")):
                continue

            if _HEADER_PATTERN.match(line):
                continue

            if _SEPARATOR_PATTERN.match(line):
                continue

            match = _ROW_PATTERN.match(line)
            if match:
                raw_interface = match.group("local_intf")
                local_circuit = match.group("local_circuit").strip()
                destination = match.group("dest")
                vc_id = match.group("vc_id")
                status = match.group("status")

                interface_name = canonical_interface_name(
                    raw_interface, os=OS.CISCO_IOS
                )

                entry: VcEntry = {
                    "local_interface": interface_name,
                    "local_circuit": local_circuit,
                    "destination": destination,
                    "status": status.upper(),
                }

                virtual_circuits.setdefault(vc_id, {})[destination] = entry

        if not virtual_circuits:
            msg = "No MPLS L2 transport VC entries found in output"
            raise ValueError(msg)

        return ShowMplsL2transportVcResult(virtual_circuits=virtual_circuits)
