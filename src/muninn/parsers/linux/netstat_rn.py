"""Parse Linux netstat numeric kernel routes."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._shell_output import command_lines
from .route import RouteDestination

if TYPE_CHECKING:
    from muninn.nulls.linux.netstat_rn import NetstatRnResultWithNulls

Genmask = Annotated[str, SchemaDoc("Destination network mask.")]
Gateway = Annotated[
    str, SchemaDoc("Numeric gateway, including 0.0.0.0 for direct routes.")
]


class KernelRoute(TypedDict):
    """Flags and TCP parameters for a kernel route."""

    flags: str
    mss: NotRequired[int]
    window: NotRequired[int]
    irtt: NotRequired[int]


class NetstatRnResult(TypedDict):
    """Kernel routes by destination, mask, interface, and gateway."""

    routes: dict[
        RouteDestination, dict[Genmask, dict[InterfaceName, dict[Gateway, KernelRoute]]]
    ]


_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+"
    r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)"
)


@register(OS.LINUX, "netstat -rn")
class NetstatRnParser(BaseParser[NetstatRnResult, "NetstatRnResultWithNulls"]):
    """Read the MSS, Window, and irtt columns of netstat."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> NetstatRnResult:
        """Keep routes to the same network via different interfaces or gateways."""
        lines = command_lines(output, cls.command)
        heading = "Destination Gateway Genmask Flags MSS Window irtt Iface"
        if (
            len(lines) < 3
            or lines[0] != "Kernel IP routing table"
            or lines[1].split() != heading.split()
        ):
            raise ValueError("Missing netstat routing table")
        result = NetstatRnResult(routes={})
        for line in lines[2:]:
            if not (row := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid route: {line}")
            interfaces = result["routes"].setdefault(row[1], {}).setdefault(row[3], {})
            gateways = interfaces.setdefault(
                canonical_interface_name(row[8], os=OS.LINUX), {}
            )
            if row[2] in gateways:
                raise ValueError(f"Duplicate route: {line}")
            entry = KernelRoute(flags=row[4])
            for field, value in zip(
                ("mss", "window", "irtt"), row.groups()[4:7], strict=True
            ):
                if populated(value):
                    if not value.isdecimal():
                        raise ValueError(f"Invalid route counter: {line}")
                    entry[field] = int(value)
            gateways[row[2]] = entry
        return result
