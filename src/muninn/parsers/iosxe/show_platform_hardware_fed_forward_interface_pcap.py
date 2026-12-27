"""Parse IOS-XE FED packet trace criteria."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import SWITCH
from muninn.parsers.iosxe._fields import (
    cli_lines,
    labeled_fields,
    named_blocks,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_forward_interface_pcap import (
        ShowFedForwardInterfacePcapResultWithNulls,
    )


Device = Annotated[str, SchemaDoc("Trace device number.")]


class Criteria(TypedDict, total=False):
    """Packet selection fields, in their printed hexadecimal representation."""

    source_system_port: str
    packet_offset: str
    packet_filter: str
    packet_mask: str


class ShowFedForwardInterfacePcapResult(TypedDict):
    """Flow ID and remote-interface trace criteria."""

    flow_id: str
    trace_scope: str
    tx_egress: dict[Device, Criteria]


_LABELS = {
    "Source System Port": "source_system_port",
    "Packet offset": "packet_offset",
    "Packet filter": "packet_filter",
    "Packet mask": "packet_mask",
}


@register(
    OS.CISCO_IOSXE,
    SWITCH
    + (
        r"forward interface (?P<interface>[^\s|]+) pcap "
        r"(?P<pcap_path>[^\s|]+) number (?P<number>\d+) flowid "
        r"(?P<flowid>[^\s|]+)"
    ),
    doc_template=(
        "show platform hardware fed switch <switch> forward interface "
        "<interface> pcap <pcap-path> number <number> flowid <flowid>"
    ),
)
class ShowFedForwardInterfacePcapParser(
    BaseParser[
        ShowFedForwardInterfacePcapResult, "ShowFedForwardInterfacePcapResultWithNulls"
    ]
):
    """Parse FED packet trace criteria."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedForwardInterfacePcapResult:
        """Read packet trace criteria."""
        lines = Lines.from_rows(cli_lines(output))
        flow = lines.expect(r"=+ Flow ID:\s*(\S+) =+")
        lines.expect("Current Packet trace should meet below Criteria")
        scope = lines.expect(r"(.+):")
        devices = named_blocks(
            lines.rows, re.compile(r"TX \(Egress\) for device (\d+):")
        )
        criteria: dict[str, Criteria] = {}
        for device, body in devices.items():
            if not body:
                raise ValueError(f"Missing criteria for {device}")
            fields = labeled_fields(body, _LABELS)
            for line in body:
                key = _LABELS[" ".join(line.partition(":")[0].split())]
                if key in fields and not re.fullmatch(
                    r"[\da-fA-F]+(?:\s+[\da-fA-F]+)*", str(fields[key])
                ):
                    raise ValueError(f"Invalid packet trace value: {line}")
            criteria[device] = cast(Criteria, fields)
        return ShowFedForwardInterfacePcapResult(
            flow_id=flow[1], trace_scope=scope[1], tx_egress=criteria
        )
