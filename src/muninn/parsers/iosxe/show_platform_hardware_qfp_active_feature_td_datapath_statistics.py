"""Parse IOS-XE QFP TD datapath statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines, named_blocks
from muninn.parsers.iosxe._qfp_fields import fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_td_datapath_statistics import (  # noqa: E501
        ShowQfpTdDatapathStatisticsResultWithNulls,
    )


PoolName = Annotated[str, SchemaDoc("TD memory pool name.")]


class PoolUsage(TypedDict, total=False):
    """Allocation counters for a TD pool."""

    alloc: int
    free: int
    fail: int


class Receive(TypedDict, total=False):
    """TD receive counters."""

    alg_proc_csum: int
    off_csum: int
    lisp_seg: int
    out_of_order: int
    retrans: int
    overlap: int
    dup_ack: int


class Send(TypedDict, total=False):
    """TD send counters."""

    rx_ack: int
    rst: int
    hold_rst: int
    tx_hold_rexmit: int
    tx_rexmit: int
    tx_seg: int


class EventsErrors(TypedDict, total=False):
    """TD event and error counters."""

    tcp_fixup_drop: int
    invalid_sync: int
    invalid_opt: int
    tcp_invalid_rx: int
    invalid_tx: int
    pkt_err: int
    mem_err: int
    pa_err: int
    hex_limit: int
    tcp_flag_noack: int
    punt_err: int
    l2_not_supported: int
    first_pkt_non_syn: int


class ShowQfpTdDatapathStatisticsResult(TypedDict, total=False):
    """Counters grouped by TD datapath section."""

    pool_usage: dict[PoolName, PoolUsage]
    receive: Receive
    send: Send
    events_errors: EventsErrors


def _pools(rows: list[str]) -> dict[str, PoolUsage]:
    pools: dict[str, PoolUsage] = {}
    for row in rows:
        match = re.fullmatch(r"([^:]+?)\s+(alloc:.*)", row)
        if not match:
            raise ValueError(f"Invalid TD pool: {row}")
        add(pools, match[1], fields([match[2]], PoolUsage), row)
    return pools


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature td datapath statistics"
)
class ShowQfpTdDatapathStatisticsParser(
    BaseParser[
        ShowQfpTdDatapathStatisticsResult, "ShowQfpTdDatapathStatisticsResultWithNulls"
    ]
):
    """Parse QFP TD datapath statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowQfpTdDatapathStatisticsResult:
        """Read one to three counters per row."""
        sections = named_blocks(
            cli_lines(output), re.compile(r"(Pool Usage|Receive|Send|Events Errors)")
        )
        result = ShowQfpTdDatapathStatisticsResult()
        for name, rows in sections.items():
            if not rows:
                raise ValueError(f"Missing counters for {name}")
            if name == "Pool Usage":
                result["pool_usage"] = _pools(rows)
            elif name == "Receive":
                result["receive"] = fields(rows, Receive)
            elif name == "Send":
                result["send"] = fields(rows, Send)
            else:
                # The CLI omits the colon for this counter.
                errors = [
                    re.sub(r"\bL2_not_supported(?:\s+|$)", "L2_not_supported: ", row)
                    for row in rows
                ]
                result["events_errors"] = fields(errors, EventsErrors)
        return result
