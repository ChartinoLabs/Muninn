"""Parse IOS-XR `show interfaces accounting`."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_interfaces_accounting import (
        ShowInterfacesAccountingResultWithNulls,
    )

ProtocolName = Annotated[str, SchemaDoc("Protocol name, such as `IP`.")]


class Counters(TypedDict):
    """Protocol counters."""

    packets_in: int
    chars_in: int
    packets_out: int
    chars_out: int


class ShowInterfacesAccountingResult(TypedDict):
    """Protocol statistics by interface."""

    interfaces: dict[InterfaceName, dict[ProtocolName, Counters]]


def _lines(output: str) -> Iterator[str]:
    """Rejoin protocol names printed above the four counters."""
    previous = ""
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if previous and re.fullmatch(r"\d+(?:\s+\d+){3}", line):
            yield previous + " " + line
            previous = ""
        else:
            if previous:
                yield previous
            previous = line
    if previous:
        yield previous


def _counter_row(line: str) -> bool:
    return bool(
        re.fullmatch(r".+?\s+\d+(?:\s+\d+){3}", line)
        or re.match(r"^\S+\s+(?:\d+$|\d+\s+\d+(?=\s|$)|\S+\s+\d+\s+\d+(?=\s|$))", line)
    )


@register(
    OS.CISCO_IOSXR,
    r"show interfaces(?: (?P<interface>[a-zA-Z-]+ ?\d\S*))? accounting",
    doc_template="show interfaces [<interface>] accounting",
)
class ShowInterfacesAccountingParser(
    BaseParser[
        ShowInterfacesAccountingResult, "ShowInterfacesAccountingResultWithNulls"
    ]
):
    """Parse show interfaces accounting."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesAccountingResult:
        """Extract interfaces accounting data."""
        interfaces: dict[str, dict[str, Counters]] = {}
        pending = ""
        current: dict[str, Counters] | None = None
        for line in _lines(output):
            if line.startswith("No accounting statistics available for "):
                name = line.split()[-1]
                interfaces[canonical_interface_name(name, os=OS.CISCO_IOSXR)] = {}
                current = None
                pending = ""
            elif INTERFACE_NAME_RE.fullmatch(line) or re.fullmatch(
                r"MgmtEth\d+/\w+/CPU\d+/\d+", line
            ):
                pending = canonical_interface_name(line, os=OS.CISCO_IOSXR)
                current = None
            elif line.startswith("Protocol ") and "Pkts In" in line:
                if not pending or pending in interfaces:
                    raise ValueError("Missing or duplicate accounting interface")
                current = {}
                interfaces[pending] = current
                pending = ""
            elif current is not None and _counter_row(line):
                protocol, pi, ci, po, co = line.rsplit(maxsplit=4)
                if protocol.split()[-1].isdigit() and " " in protocol:
                    raise ValueError(f"Extra accounting column: {line}")
                if protocol in current:
                    raise ValueError(f"Duplicate accounting protocol: {protocol}")
                current[protocol] = Counters(
                    packets_in=int(pi),
                    chars_in=int(ci),
                    packets_out=int(po),
                    chars_out=int(co),
                )
        if not interfaces:
            raise ValueError("No accounting statistics")
        return {"interfaces": interfaces}
