"""Parse NX-OS HSRP MTS headers and payload bytes."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import fields, row_fields
from muninn.parsers.nxos._tables import blocks
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hsrp_internal_event_history_msgs import (
        ShowHsrpInternalEventHistoryMsgsResultWithNulls,
    )


Offset = Annotated[str, SchemaDoc("Payload byte offset in hexadecimal.")]


class Message(TypedDict):
    """MTS envelope and displayed payload bytes."""

    number: int
    timestamp: str
    process: str
    event: str
    message_type: str
    opcode: str
    opcode_number: NotRequired[int]
    id: str
    ret: str
    src: NotRequired[str]
    dst: NotRequired[str]
    flags: NotRequired[str]
    ha_seqno: NotRequired[str]
    rr_token: NotRequired[str]
    sync: NotRequired[str]
    payload_size: NotRequired[int]
    payload: NotRequired[dict[Offset, str]]


class ShowHsrpInternalEventHistoryMsgsResult(TypedDict):
    """MTS event history in the order displayed."""

    messages: list[Message]


_HEADER = (
    r"\[(?P<number>\d+)\] (?P<timestamp>\d{4} \S+ +\d+ \S+) "
    r"\[(?P<process>[^]]+)\] (?P<event>\S+)\s+\[(?P<message_type>[^]]+)\] "
    r"Opc:(?P<opcode>\S+)\((?P<opcode_number>[^)]+)\), Id:(?P<id>\S+), Ret:(?P<ret>.+)"
)
_DETAILS = (
    r"Src:(?P<src>\S+), Dst:(?P<dst>\S+), Flags:(?P<flags>.+)",
    r"HA_SEQNO:(?P<ha_seqno>\S+), RRtoken:(?P<rr_token>\S+), "
    r"Sync:(?P<sync>\S+), Payloadsize:(?P<payload_size>\S+)",
)


def _payload(rows: list[str]) -> dict[str, str]:
    payload: dict[str, str] = {}
    for row in rows:
        if not (
            m := re.fullmatch(
                r"(0x[\da-fA-F]+):\s+([\da-fA-F]{2}(?: [\da-fA-F]{2})*)", row
            )
        ):
            raise ValueError(f"Invalid payload: {row}")
        insert(payload, m[1], m[2], row)
    if not payload:
        raise ValueError("Missing payload bytes")
    return payload


@register(OS.CISCO_NXOS, "show hsrp internal event-history msgs")
class ShowHsrpInternalEventHistoryMsgsParser(
    BaseParser[
        ShowHsrpInternalEventHistoryMsgsResult,
        "ShowHsrpInternalEventHistoryMsgsResultWithNulls",
    ]
):
    """Parse HSRP MTS headers and payload bytes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.FHRP, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHsrpInternalEventHistoryMsgsResult:
        """Parse the CLI output."""
        rows = lines(output, "show hsrp internal event-history msgs")
        messages: list[Message] = []
        for header, body in blocks(rows, _HEADER):
            start = body.index("Payload:") if "Payload:" in body else len(body)
            data = row_fields(header, number=int, opcode_number=int)
            data.update(fields(body[:start], _DETAILS, payload_size=int))
            if start < len(body):
                data["payload"] = _payload(body[start + 1 :])
            messages.append(cast(Message, data))
        return {"messages": messages}
