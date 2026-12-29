"""Parse Fortinet FortiOS 'fnsysctl ifconfig' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    insert,
    lines,
    read_fields,
    read_row,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.fnsysctl_ifconfig import (
        FnsysctlIfconfigResultWithNulls,
    )

IPv6Address = Annotated[str, SchemaDoc("IPv6 interface address.")]


class Interface(TypedDict, total=False):
    """Link, addressing, and statistics as printed by ifconfig."""

    link_encap: str
    hwaddr: str
    inet_addr: str
    broadcast: str
    mask: str
    inet_addr6: dict[IPv6Address, int]
    link_local6: dict[IPv6Address, int]
    flags: list[str]
    mtu: int
    metric: int
    rx_packets: int
    rx_errors: int
    rx_dropped: int
    rx_overruns: int
    rx_frame: int
    tx_packets: int
    tx_errors: int
    tx_dropped: int
    tx_overruns: int
    tx_carrier: int
    collisions: int
    txqueuelen: int
    rx_bytes: int
    rx_size: str
    tx_bytes: int
    tx_size: str
    interrupt: int


class FnsysctlIfconfigResult(TypedDict):
    """Interface names and statistics."""

    interfaces: dict[InterfaceName, Interface]


_HEADER = r"(\S+)\s+Link encap:(.+?)(?:\s+HWaddr (\S+))?"
_COUNTS = r"packets:(\S+) errors:(\S+) dropped:(\S+) overruns:(\S+) "
_ROWS = {
    r"inet addr:(\S+)(?:\s+Bcast:(\S+))?\s+Mask:(\S+)": (
        "inet_addr",
        "broadcast",
        "mask",
    ),
    "RX " + _COUNTS + r"frame:(\S+)": (
        "rx_packets",
        "rx_errors",
        "rx_dropped",
        "rx_overruns",
        "rx_frame",
    ),
    "TX " + _COUNTS + r"carrier:(\S+)": (
        "tx_packets",
        "tx_errors",
        "tx_dropped",
        "tx_overruns",
        "tx_carrier",
    ),
    r"collisions:(\S+) txqueuelen:(\S+)": ("collisions", "txqueuelen"),
    r"RX bytes:(\S+) \(([^)]+)\)\s+TX bytes:(\S+) \(([^)]+)\)": (
        "rx_bytes",
        "rx_size",
        "tx_bytes",
        "tx_size",
    ),
    r"Interrupt:(\S+)": ("interrupt",),
}


def _detail(entry: Interface, row: str) -> None:
    if flags := re.fullmatch(r"(.+?)\s+MTU:(\S+)\s+Metric:(\S+)", row):
        insert(cast(dict, entry), "flags", flags[1].split(), row)
        read_fields(
            cast(dict, entry), Interface, ("mtu", "metric"), (flags[2], flags[3]), row
        )
    elif address := re.fullmatch(
        r"(inet addr6|link-local6): (\S+) prefixlen (\d+)", row
    ):
        prefixes = (
            entry.setdefault("inet_addr6", {})
            if address[1] == "inet addr6"
            else entry.setdefault("link_local6", {})
        )
        insert(prefixes, address[2], int(address[3]), row)
    elif not read_row(cast(dict, entry), Interface, _ROWS, row):
        raise ValueError(f"Unexpected ifconfig field: {row}")


@register(OS.FORTINET_FORTIOS, "fnsysctl ifconfig")
class FnsysctlIfconfigParser(
    BaseParser[FnsysctlIfconfigResult, "FnsysctlIfconfigResultWithNulls"]
):
    """Parse 'fnsysctl ifconfig'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> FnsysctlIfconfigResult:
        """Read each interface block and its link counters."""
        interfaces: dict[str, Interface] = {}
        entry = None
        output = re.sub(r"\r?\n[ \t]+(?=Link encap:)", " ", output)
        for row in lines(output):
            if header := re.fullmatch(_HEADER, row):
                entry = Interface()
                if populated(header[2]):
                    entry["link_encap"] = header[2]
                if populated(header[3]):
                    entry["hwaddr"] = header[3]
                insert(interfaces, header[1], entry, row)
            elif entry is not None:
                _detail(entry, row)
            else:
                raise ValueError(f"Missing interface before {row}")
        if not interfaces or any(
            "flags" not in interface for interface in interfaces.values()
        ):
            raise ValueError("Missing interface flags")
        return {"interfaces": interfaces}
