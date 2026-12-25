"""Parse IOS-XE 'show xdr linecard' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_xdr_linecard import ShowXdrLinecardResultWithNulls


SlotNumber = Annotated[str, SchemaDoc("XDR line card slot number.")]


class Linecard(TypedDict):
    """Peer status and IPC counters."""

    status: str
    ipc_messages_sent: NotRequired[int]
    next_sequence_number_to_send: NotRequired[int]
    maximum_sequence_number_expected: NotRequired[int]


class ShowXdrLinecardResult(TypedDict):
    """XDR peers by slot."""

    slots: dict[SlotNumber, Linecard]


@register(OS.CISCO_IOSXE, "show xdr linecard")
class ShowXdrLinecardParser(
    BaseParser[ShowXdrLinecardResult, "ShowXdrLinecardResultWithNulls"]
):
    """Read XDR peer status and sequence counters by slot."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowXdrLinecardResult:
        """Read XDR peer status and sequence counters by slot."""
        slots: dict[str, Linecard] = {}
        for header, body in blocks(
            cli_lines(output), r"XDR slot number (\d+), status\s+(.+)"
        ):
            peer = Linecard(status=header[2])
            lines = Lines("\n".join(body))
            if (value := lines.number(r"IPC messages sent\s+(.+)")) is not None:
                peer["ipc_messages_sent"] = value
            if (
                value := lines.number(r"Next sequence number to send\s+(.+)")
            ) is not None:
                peer["next_sequence_number_to_send"] = value
            if (
                value := lines.number(r"Maximum sequence number expected\s+(.+)")
            ) is not None:
                peer["maximum_sequence_number_expected"] = value
            lines.finish()
            add(slots, header[1], peer, header[0])
        if not slots:
            raise ValueError("Missing XDR peer status")
        return {"slots": slots}
