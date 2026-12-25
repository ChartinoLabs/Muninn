"""Parse TCP and serial counters from IOS-XE raw sockets."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._raw_socket import numbers, rows
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_raw_socket_tcp_statistic import (
        ShowRawSocketTcpStatisticResultWithNulls,
    )


class SerialStatistics(TypedDict, total=False):
    """Serial line index and TCP traffic counters."""

    idx: int
    sessions: int
    tcp_in_bytes: int
    tcp_out_bytes: int
    tcp_to_tty_frames: int
    tty_to_tcp_frames: int


class ShowRawSocketTcpStatisticResult(TypedDict, total=False):
    """Named VRFs and interfaces with a blank VRF column."""

    vrfs: dict[VrfName, dict[InterfaceName, SerialStatistics]]
    interfaces: dict[InterfaceName, SerialStatistics]


_COLUMNS = (
    "Interface idx vrf_name sessions tcp_in_bytes tcp_out_bytes "
    "tcp_to_tty_frames tty_to_tcp_frames"
)


@register(OS.CISCO_IOSXE, "show raw-socket tcp statistic")
class ShowRawSocketTcpStatisticParser(
    BaseParser[
        ShowRawSocketTcpStatisticResult, "ShowRawSocketTcpStatisticResultWithNulls"
    ]
):
    """Parse 'show raw-socket tcp statistic'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRawSocketTcpStatisticResult:
        """Key counters by interface within the printed VRF, when present."""
        result: ShowRawSocketTcpStatisticResult = {}
        for line, cells in rows(output, "TCP-Serial Statistics", _COLUMNS):
            interface, idx, vrf, sessions, received, sent, to_tty, to_tcp = cells
            counters = numbers(
                line,
                idx=idx,
                sessions=sessions,
                tcp_in_bytes=received,
                tcp_out_bytes=sent,
                tcp_to_tty_frames=to_tty,
                tty_to_tcp_frames=to_tcp,
            )
            if vrf:
                interfaces = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                interfaces = result.setdefault("interfaces", {})
            add(interfaces, interface, cast(SerialStatistics, counters), line)
        return result
