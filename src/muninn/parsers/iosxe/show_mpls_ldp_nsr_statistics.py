"""Parse IOS-XE 'show mpls ldp nsr statistics' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import LdpPeerId, SchemaDoc
from muninn.tags import ParserTag

from ._fields import ReportHeader, add, cli_lines, report_header
from ._mpls import LDP_ID, NUMBER, MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_ldp_nsr_statistics import (
        ShowMplsLdpNsrStatisticsResultWithNulls,
    )


AckType = Annotated[str, SchemaDoc("Acknowledgment type.")]
RecordType = Annotated[str, SchemaDoc("Session synchronization record type.")]
MessageType = Annotated[str, SchemaDoc("Session synchronization message type.")]
State = Annotated[str, SchemaDoc("Checkpoint or synchronization message state.")]


class Records(TypedDict, total=False):
    """Record allocation counters."""

    created: int
    freed: int


class Peer(TypedDict, total=False):
    """In-label operations and transmission queue counters."""

    in_label_request: Records
    in_label_withdraw: Records
    local_address_withdraw_set: int
    local_address_withdraw_cleared: int
    transmit_contexts_enqueued: int
    transmit_contexts_dequeued: int


class Totals(TypedDict):
    """NSR record totals reported across peers."""

    in_label_request: Records
    in_label_withdraw: Records
    local_address_withdraw: Records


class Checkpoints(TypedDict, total=False):
    """Checkpoint messages for one acknowledgment type."""

    sent: int
    in_queue: int
    states: dict[State, int]


class SessionSync(TypedDict, total=False):
    """Synchronization records and messages by type and state."""

    session_sync_messages_sent: int
    records: dict[RecordType, Records]
    message_states: dict[MessageType, dict[State, int]]
    sync_done_messages_sent: int


class ShowMplsLdpNsrStatisticsResult(ReportHeader):
    """NSR peer and aggregate statistics."""

    peers: NotRequired[dict[LdpPeerId, Peer]]
    totals: Totals
    acknowledgments: NotRequired[dict[AckType, Checkpoints]]
    session_sync: NotRequired[SessionSync]


_RECORDS = rf" Records created: {NUMBER}, freed: {NUMBER}"


def _records(row: re.Match[str]) -> Records:
    entry = Records()
    if row[1]:
        entry["created"] = int(row[1])
    if row[2]:
        entry["freed"] = int(row[2])
    return entry


def _peer(lines: MplsLines) -> Peer:
    entry = Peer()
    if row := lines.accept("In label Request" + _RECORDS):
        entry["in_label_request"] = _records(row)
    if row := lines.accept("In label Withdraw" + _RECORDS):
        entry["in_label_withdraw"] = _records(row)
    if row := lines.accept(rf"Local Address Withdraw Set: {NUMBER}, Cleared: {NUMBER}"):
        if row[1]:
            entry["local_address_withdraw_set"] = int(row[1])
        if row[2]:
            entry["local_address_withdraw_cleared"] = int(row[2])
    if row := lines.accept(
        rf"Transmit contexts enqueued: {NUMBER}, dequeued: {NUMBER}"
    ):
        if row[1]:
            entry["transmit_contexts_enqueued"] = int(row[1])
        if row[2]:
            entry["transmit_contexts_dequeued"] = int(row[2])
    return entry


def _checkpoints(lines: MplsLines) -> Checkpoints:
    result = Checkpoints()
    if (sent := lines.accept(rf"Number of chkpt msg sent: {NUMBER}")) and sent[1]:
        result["sent"] = int(sent[1])
    if (queued := lines.accept(rf"Number of chkpt msg in queue: {NUMBER}")) and queued[
        1
    ]:
        result["in_queue"] = int(queued[1])
    while row := lines.accept(rf"Number of chkpt msg in state (\S+): {NUMBER}"):
        if row[2]:
            add(result.setdefault("states", {}), row[1], int(row[2]), row[0])
    return result


def _session(lines: MplsLines) -> SessionSync:
    result = SessionSync()
    if (sent := lines.accept(rf"Number of session-sync msg sent: {NUMBER}")) and sent[
        1
    ]:
        result["session_sync_messages_sent"] = int(sent[1])
    while row := lines.accept(rf"Number of (.+) records (created|freed): {NUMBER}"):
        if row[3]:
            counters = result.setdefault("records", {}).setdefault(row[1], Records())
            add(cast(dict, counters), row[2], int(row[3]), row[0])
    while row := lines.accept(rf"Number of (.+) msg in state (\S+): {NUMBER}"):
        if row[3]:
            states = result.setdefault("message_states", {}).setdefault(row[1], {})
            add(states, row[2], int(row[3]), row[0])
    if (done := lines.accept(rf"Number of sync-done msg sent: {NUMBER}")) and done[1]:
        result["sync_done_messages_sent"] = int(done[1])
    return result


@register(OS.CISCO_IOSXE, "show mpls ldp nsr statistics")
class ShowMplsLdpNsrStatisticsParser(
    BaseParser[
        ShowMplsLdpNsrStatisticsResult, "ShowMplsLdpNsrStatisticsResultWithNulls"
    ]
):
    """Read LDP peer, checkpoint, and session sync counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsLdpNsrStatisticsResult:
        """Read LDP peer, checkpoint, and session sync counters."""
        rows = cli_lines(output)
        metadata = report_header(rows)
        lines = MplsLines("\n".join(rows))
        peers: dict[str, Peer] = {}
        while peer := lines.accept(rf"Peer: ({LDP_ID})"):
            add(peers, peer[1], _peer(lines), peer[0])
        totals = Totals(
            in_label_request=_records(lines.take("Total In label Request" + _RECORDS)),
            in_label_withdraw=_records(
                lines.take("Total In label Withdraw" + _RECORDS)
            ),
            local_address_withdraw=_records(
                lines.take("Total Local Address Withdraw" + _RECORDS)
            ),
        )
        acks: dict[str, Checkpoints] = {}
        while header := lines.accept(r"(.+) Acks:"):
            add(acks, header[1], _checkpoints(lines), header[0])
        result = ShowMplsLdpNsrStatisticsResult(**metadata, totals=totals)
        if peers:
            result["peers"] = peers
        if acks:
            result["acknowledgments"] = acks
        if lines.accept("Session Sync:"):
            result["session_sync"] = _session(lines)
        lines.finish()
        return result
