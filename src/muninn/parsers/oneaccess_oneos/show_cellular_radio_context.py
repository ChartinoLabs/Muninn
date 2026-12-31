"""Parse OneAccess OneOS 'show cellular-radio context' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    PAIR,
    blocks,
    insert,
    labeled,
    lines,
    port,
    read_fields,
    require,
)
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_cellular_radio_context import (
        ShowCellularRadioContextResultWithNulls,
    )

ContextId = Annotated[str, SchemaDoc("Cellular context number.")]


class Statistics(TypedDict):
    """Packet and byte counters."""

    tx_packets: NotRequired[int]
    rx_packets: NotRequired[int]
    tx_packet_errors: NotRequired[int]
    rx_packet_errors: NotRequired[int]
    tx_packet_overflows: NotRequired[int]
    rx_packet_overflows: NotRequired[int]
    tx_bytes: NotRequired[int]
    rx_bytes: NotRequired[int]


class Connection(TypedDict):
    """Data connection state."""

    address: NotRequired[str]
    subnet: NotRequired[str]
    gateway: NotRequired[str]
    primary_dns: NotRequired[str]
    secondary_dns: NotRequired[str]
    packet_data_connection: NotRequired[str]
    last_call_end_reason: NotRequired[str]
    data_statistics: NotRequired[Statistics]


class Context(TypedDict):
    """Cellular controller and connection details."""

    cellular_controller: NotRequired[int]
    internal_context_id: NotRequired[int]
    interface: NotRequired[str]
    usb_path: NotRequired[str]
    cellular_profile: NotRequired[int]
    rx_speed: NotRequired[int]
    rx_speed_max: NotRequired[int]
    tx_speed: NotRequired[int]
    tx_speed_max: NotRequired[int]
    call_manager_state: NotRequired[str]
    mtu: NotRequired[int]
    data_bearer_technology: NotRequired[str]
    connections: NotRequired[dict[AddressFamily, Connection]]


class ShowCellularRadioContextResult(TypedDict):
    """Cellular contexts with counters by address family."""

    contexts: dict[ContextId, Context]


_CONTEXT = {
    r"Cellular controller:\s*(.+)": ("cellular_controller",),
    r"Internal context Id:\s*(.+)": ("internal_context_id",),
    r"Interface\s*:\s*(.+), USB-Path:\s*(.+)": ("interface", "usb_path"),
    r"Cellular profile\s*:\s*(.+)": ("cellular_profile",),
    rf"rxSpeed/max\s*:\s*{PAIR}": ("rx_speed", "rx_speed_max"),
    rf"txSpeed/max\s*:\s*{PAIR}": ("tx_speed", "tx_speed_max"),
    r"Call manager state\s*:\s*(.+)": ("call_manager_state",),
    r"Mtu\s*:\s*(.+)": ("mtu",),
    r"Data bearer technology\s*:\s*(.+)": ("data_bearer_technology",),
}
_CONVERT = {
    "interface": port,
    **dict.fromkeys(
        (
            "cellular_controller",
            "internal_context_id",
            "cellular_profile",
            "rx_speed",
            "rx_speed_max",
            "tx_speed",
            "tx_speed_max",
            "mtu",
        ),
        int,
    ),
}
_CONNECTION = {
    "Address": "address",
    "Subnet": "subnet",
    "Gateway": "gateway",
    "Primary Dns": "primary_dns",
    "Secondary Dns": "secondary_dns",
    "Packet data connection": "packet_data_connection",
    "Last call end reason": "last_call_end_reason",
}
_STATS = {
    f"{side} {name}": f"{side.lower()}_{name.replace(' ', '_')}"
    for side in ("Tx", "Rx")
    for name in ("packets", "packet errors", "packet overflows", "bytes")
}


def _connection(rows: list[str]) -> dict:
    index = next(
        (i for i, r in enumerate(rows) if r.startswith("Data statistics")), len(rows)
    )
    result = labeled(rows[:index], _CONNECTION)
    if index < len(rows):
        require(r"Data statistics\s*:\s*(?:<not available>)?", rows[index])
        stats = labeled(rows[index + 1 :], _STATS, dict.fromkeys(_STATS.values(), int))
        if stats:
            result["data_statistics"] = stats
    return result


@register(OS.ONEACCESS_ONEOS, "show cellular-radio context")
class ShowCellularRadioContextParser(
    BaseParser[
        ShowCellularRadioContextResult, "ShowCellularRadioContextResultWithNulls"
    ]
):
    """Parse 'show cellular-radio context'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowCellularRadioContextResult:
        """Read cellular contexts with counters by address family."""
        result = ShowCellularRadioContextResult(contexts={})
        for head, rows in blocks(lines(output, cls.command), r"Context (\d+)"):
            if not rows or not re.fullmatch("=+", rows[0]):
                raise ValueError(f"Missing context divider: {rows[:1]}")
            context: dict = {}
            remaining = rows[1:]
            while remaining and not re.fullmatch(r"\S+ connection", remaining[0]):
                read_fields(context, remaining.pop(0), _CONTEXT, _CONVERT)
            for family, data in (
                blocks(remaining, r"(\S+) connection") if remaining else []
            ):
                connection = _connection(data)
                if connection:
                    insert(
                        context.setdefault("connections", {}),
                        family[1],
                        connection,
                        family[0],
                    )
            insert(result["contexts"], head[1], cast(Context, context), head[0])
        return result
