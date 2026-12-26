"""Parse NX-OS port counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import interface_name, present
from muninn.parsers.nxos._tables import NUMBER
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.slot_dpu_pdsctl_show_port_statistics import (
        SlotDpuPdsctlShowPortStatisticsResultWithNulls,
    )


Counter = Annotated[str, SchemaDoc("Field label in the port statistics table.")]


class SlotDpuPdsctlShowPortStatisticsResult(TypedDict):
    """Counters keyed by port and field name."""

    interfaces: dict[InterfaceName, dict[Counter, int]]


_COUNTER = re.compile(
    rf"(?:(?P<port>{INTERFACE_NAME})\s+|\s+)"
    rf"(?P<field>\S+(?: \S+)*)(?:\s{{2,}}(?P<count>{NUMBER}))?"
)


def _counter(row: str) -> re.Match[str]:
    m = _COUNTER.fullmatch(row)
    if not m or (
        m["count"] is None
        and not re.fullmatch(
            r"(?:FRAMES|OCTETS|TX|RX|RSFEC)(?: [A-Z0-9]+)+", m["field"]
        )
    ):
        raise ValueError(f"Invalid port counter: {row}")
    return m


@register(
    OS.CISCO_NXOS,
    r'slot (?P<slot>\d+) dpu (?P<dpu>\d+) quoted "pdsctl show port statistics"',
    doc_template='slot <slot> dpu <dpu> quoted "pdsctl show port statistics"',
)
class SlotDpuPdsctlShowPortStatisticsParser(
    BaseParser[
        SlotDpuPdsctlShowPortStatisticsResult,
        "SlotDpuPdsctlShowPortStatisticsResultWithNulls",
    ]
):
    """Parse port counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> SlotDpuPdsctlShowPortStatisticsResult:
        """Parse the CLI output."""
        rows = lines(
            output,
            r'slot \d+ dpu \d+ quoted "pdsctl show port statistics"',
            keep_indent=True,
        )
        header = next(rows, "")
        if header.split() != ["PortId", "Field", "Count"]:
            raise ValueError(f"Expected port statistics: {header}")
        interfaces: dict[str, dict[str, int]] = {}
        port = ""
        for row in rows:
            if INTERFACE_NAME_RE.fullmatch(row):
                continuation = next(rows, "")
                if not continuation.startswith(" "):
                    raise ValueError(f"Incomplete port: {row} {continuation}")
                row += continuation
            m = _counter(row)
            if m["port"]:
                port = interface_name(m["port"])
                insert(interfaces, port, {}, row)
            if not port:
                raise ValueError(f"Missing port: {row}")
            if present(m["count"]):
                insert(interfaces[port], m["field"], int(m["count"]), row)
        if not interfaces:
            raise ValueError("No port statistics")
        return {"interfaces": interfaces}
