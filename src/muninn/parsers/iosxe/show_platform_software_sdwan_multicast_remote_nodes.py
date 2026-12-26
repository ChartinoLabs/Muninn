"""Parse IOS-XE SD-WAN multicast remote nodes."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER as COUNT
from ._fields import CELL, add, cli_lines
from ._l2vpn import match_columns
from ._security import Lines, counters, has_value
from .show_sdwan_bfd_sessions import SystemIp

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_sdwan_multicast_remote_nodes import (
        ShowPlatformSoftwareSdwanMulticastRemoteNodesResultWithNulls,
    )


class JoinPrune(TypedDict, total=False):
    """Join and prune counts for a multicast tree."""

    join: int
    prune: int


class Messages(TypedDict, total=False):
    """Message counts by tree type."""

    x_g: JoinPrune
    s_g: JoinPrune


class RemoteNode(TypedDict, total=False):
    """Overlay flags, mode, label, and message counters."""

    replicator: bool
    delete_pending: bool
    spt_only_mode: str
    msdp_i_work: str
    label: int
    received: Messages
    sent: Messages


class ShowPlatformSoftwareSdwanMulticastRemoteNodesResult(TypedDict):
    """Overlay nodes by system IP."""

    remote_nodes: dict[SystemIp, RemoteNode]


def _messages(x_g: str, s_g: str, row: str) -> Messages:
    messages: dict[str, JoinPrune] = {}
    for key, value in (("x_g", x_g), ("s_g", s_g)):
        if not has_value(value):
            continue
        pair = re.fullmatch(rf"({COUNT})/({COUNT})", value)
        if not pair:
            raise ValueError(f"Invalid join/prune counters: {row}")
        counts = counters(row, join=pair[1], prune=pair[2])
        if counts:
            messages[key] = cast(JoinPrune, counts)
    return cast(Messages, messages)


def _node(row: re.Match[str]) -> RemoteNode:
    flags, _, mode, msdp, label, rx_x, rx_s, tx_x, tx_s = row.groups()
    entry = RemoteNode()
    if "*" in flags:
        entry["replicator"] = True
    if "^" in flags:
        entry["delete_pending"] = True
    if has_value(mode):
        entry["spt_only_mode"] = mode
    if has_value(msdp):
        entry["msdp_i_work"] = msdp
    if has_value(label):
        entry["label"] = int(label)
    if received := _messages(rx_x, rx_s, row[0]):
        entry["received"] = received
    if sent := _messages(tx_x, tx_s, row[0]):
        entry["sent"] = sent
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software sdwan multicast remote-nodes vrf (?P<vrf>\d+)",
    doc_template="show platform software sdwan multicast remote-nodes vrf <vrf>",
)
class ShowPlatformSoftwareSdwanMulticastRemoteNodesParser(
    BaseParser[
        ShowPlatformSoftwareSdwanMulticastRemoteNodesResult,
        "ShowPlatformSoftwareSdwanMulticastRemoteNodesResultWithNulls",
    ]
):
    """Parse SD-WAN multicast remote nodes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSdwanMulticastRemoteNodesResult:
        """Read SD-WAN multicast remote nodes."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect(
            r"Multicast SDWAN Overlay Remote Nodes "
            r"\(\* - Replicator, \^ - Delete Pending\):"
        )
        lines.expect(r"Received\s+Sent")
        lines.expect(r"SPT-Only\s+MSDP" + r"\s+\(X,G\)\s+\(S,G\)" * 2)
        heading = lines.expect(
            r"System IP\s+Mode\s+I-Work\s+Label" + r"\s+Join/Prune" * 4
        )
        result = ShowPlatformSoftwareSdwanMulticastRemoteNodesResult(remote_nodes={})
        starts = [
            0,
            *(
                m.start()
                for m in re.finditer(r"Mode|I-Work|Label|Join/Prune", heading[0])
            ),
        ]
        pattern = re.compile(
            rf"([*^]*)({IPV4_ADDRESS})\s+({CELL})\s+({CELL})\s+({COUNT})"
            + rf"\s+({CELL})" * 4
        )
        for line in lines.rows:
            row = match_columns(pattern, line, starts)
            add(result["remote_nodes"], row[2], _node(row), row[0])
        if not result["remote_nodes"]:
            raise ValueError("Missing remote nodes")
        return result
