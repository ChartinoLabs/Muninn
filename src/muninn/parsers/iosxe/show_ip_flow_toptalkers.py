"""Parse show ip flow toptalkers on IOS and IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported, table_fields
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_flow_toptalkers import (
        ShowIpFlowToptalkersResultWithNulls,
    )


class Flow(TypedDict):
    """One flow in the ranking."""

    source_interface: str
    source_ip: str
    destination_interface: NotRequired[str]
    destination_ip: str
    protocol: str
    source_port: NotRequired[str]
    destination_port: NotRequired[str]
    packets: NotRequired[int]


class ShowIpFlowToptalkersResult(TypedDict):
    """Ranked NetFlow talkers."""

    flows: list[Flow]


@register(OS.CISCO_IOS, "show ip flow toptalkers")
@register(OS.CISCO_IOSXE, "show ip flow toptalkers")
class ShowIpFlowToptalkersParser(
    BaseParser[ShowIpFlowToptalkersResult, "ShowIpFlowToptalkersResultWithNulls"]
):
    """Parse show ip flow toptalkers on IOS and IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpFlowToptalkersResult:
        """Preserve the order of flows and hexadecimal protocol and port values."""
        lines = Lines(output, cls.command)
        header = lines.expect(
            r"SrcIf\s+SrcIPaddress\s+DstIf\s+DstIPaddress\s+Pr\s+SrcP\s+DstP\s+Pkts"
        )
        flows = []
        while lines.rows:
            line = lines.next_line
            if 1 < len(line.split()) < 8:
                values = table_fields(line, header[0])
                if not all(values[i] for i in (0, 1, 3, 4)):
                    raise ValueError(f"Invalid flow: {line}")
                lines.rows[0] = " ".join(value or "-" for value in values)
            row = lines.client(
                rf"(\S+)\s+({IPV4_ADDRESS})\s+(\S+)\s+({IPV4_ADDRESS})\s+"
                rf"(\S+)\s+(\S+)\s+(\S+)(?:\s+{NUMBER})?"
            )
            if not row:
                raise ValueError(f"Invalid flow: {lines.next_line}")
            flow = Flow(
                source_interface=canonical_interface_name(row[1], os=cls.os),
                source_ip=row[2],
                destination_ip=row[4],
                protocol=row[5],
            )
            if is_reported(row[3]):
                flow["destination_interface"] = canonical_interface_name(
                    row[3], os=cls.os
                )
            if is_reported(row[6]):
                flow["source_port"] = row[6]
            if is_reported(row[7]):
                flow["destination_port"] = row[7]
            if row[8]:
                flow["packets"] = int(row[8])
            flows.append(flow)
        if not flows:
            raise ValueError("No flows")
        return {"flows": flows}
