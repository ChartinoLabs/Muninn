"""Parse NX-OS MFIB operations with repeated timestamps."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import MISSING, interface_name, row_fields
from muninn.parsers.nxos._tables import NUMBER, blocks, check_new
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_forwarding_internal_trace_mfib_v4_route_history import (
        ShowForwardingInternalTraceMfibV4RouteHistoryResultWithNulls,
    )


Slot = Annotated[str, SchemaDoc("Slot number.")]
VdcId = Annotated[str, SchemaDoc("Virtual device context ID.")]
TableId = Annotated[str, SchemaDoc("Forwarding table ID.")]


class Operation(TypedDict, total=False):
    """One operation or response in CLI order."""

    time: str
    oifl_idx: int
    rpfif: InterfaceName
    df_ord: int
    h_handle: str
    l_flags: str
    flags: str
    flags2: str
    xid: str
    operation: str
    pfm_idx: str
    marker: int
    packet_count: int


class ShowForwardingInternalTraceMfibV4RouteHistoryResult(TypedDict):
    """Route histories by slot, VDC, table, group prefix, and source."""

    slots: dict[
        Slot,
        dict[VdcId, dict[TableId, dict[Prefix, dict[SourceAddress, list[Operation]]]]],
    ]


_KEY = (
    rf"KEY: \((\d+) vdc_id (\d+) table, ({IPV4_PREFIX})"
    rf" group, ({IPV4_ADDRESS}) source\)"
)
_HEADER = (
    "Time oifl_idx rpfif df_ord h_handle l_flags"
    " flags flags2 xid Operation pfm_idx marker PktCount"
)
_ROW = re.compile(
    rf"(?P<time>\d+/\d+/\d+ \S+)\s+(?P<oifl_idx>{NUMBER})\s+"
    rf"(?:(?P<rpfif>{INTERFACE_NAME}|{MISSING})\s+)?(?P<df_ord>{NUMBER})\s+"
    r"(?P<h_handle>\S+)\s+(?P<l_flags>\S+)\s+(?P<flags>\S+)\s+"
    r"(?P<flags2>\S+)\s+(?P<xid>\S+)\s+(?P<operation>.+?)\s+"
    rf"(?P<pfm_idx>\S+)\s+(?P<marker>{NUMBER})\s+(?P<packet_count>{NUMBER})"
)


def _history(rows: list[str]) -> list[Operation]:
    if len(rows) < 2 or " ".join(rows[0].split()) != _HEADER:
        raise ValueError(f"Expected MFIB operation table: {rows[:1]}")
    history = []
    for row in rows[1:]:
        if not (m := _ROW.fullmatch(row)):
            raise ValueError(f"Invalid MFIB operation: {row}")
        history.append(
            cast(
                Operation,
                row_fields(
                    m,
                    oifl_idx=int,
                    rpfif=interface_name,
                    df_ord=int,
                    marker=int,
                    packet_count=int,
                ),
            )
        )
    return history


@register(OS.CISCO_NXOS, "show forwarding internal trace mfib v4-route-history")
class ShowForwardingInternalTraceMfibV4RouteHistoryParser(
    BaseParser[
        ShowForwardingInternalTraceMfibV4RouteHistoryResult,
        "ShowForwardingInternalTraceMfibV4RouteHistoryResultWithNulls",
    ]
):
    """Parse MFIB operations with repeated timestamps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowForwardingInternalTraceMfibV4RouteHistoryResult:
        """Parse the CLI output."""
        rows = lines(output, "show forwarding internal trace mfib v4-route-history")
        result: ShowForwardingInternalTraceMfibV4RouteHistoryResult = {"slots": {}}
        for slot, body in blocks(rows, r"slot\s+(\d+)"):
            check_new(result["slots"], slot[1], slot[0])
            vdcs = result["slots"].setdefault(slot[1], {})
            if not body or not re.fullmatch("=+", body[0]):
                raise ValueError(f"Expected slot divider: {body[:1]}")
            for key, table in blocks(body[1:], _KEY):
                groups = vdcs.setdefault(key[1], {}).setdefault(key[2], {})
                insert(groups.setdefault(key[3], {}), key[4], _history(table), key[0])
        return result
