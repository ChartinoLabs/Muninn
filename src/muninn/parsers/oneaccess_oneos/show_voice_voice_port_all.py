"""Parse OneAccess OneOS 'show voice voice-port all' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import cells, insert, lines, require
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_voice_voice_port_all import (
        ShowVoiceVoicePortAllResultWithNulls,
    )

PortNumber = Annotated[str, SchemaDoc("Voice port number.")]


class VoicePort(TypedDict):
    """Voice port type and state."""

    lp: NotRequired[int]
    sense: NotRequired[str]
    if_state: NotRequired[str]
    vp_state: NotRequired[str]


class ShowVoiceVoicePortAllResult(TypedDict):
    """Voice ports and logical port state."""

    ports: dict[PortNumber, VoicePort]


@register(OS.ONEACCESS_ONEOS, "show voice voice-port all")
class ShowVoiceVoicePortAllParser(
    BaseParser[ShowVoiceVoicePortAllResult, "ShowVoiceVoicePortAllResultWithNulls"]
):
    """Parse 'show voice voice-port all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVoiceVoicePortAllResult:
        """Read voice ports and logical port state."""
        result = ShowVoiceVoicePortAllResult(ports={})
        for row in lines(output, cls.command):
            m = require(
                r"port : (\d+) lp : (\S+) sense : (\S+(?: \[[^]]+\])?)"
                r"(?: if-state : (\S+)(?: \(vp-state : (\S+?) ?\))?"
                r"| vp-state : (\S+))?",
                " ".join(row.split()),
            )
            entry = cells(
                row,
                ("lp", "sense", "if_state", "vp_state"),
                (m[2], m[3], m[4], m[5] or m[6]),
                {"lp": int},
            )
            insert(result["ports"], m[1], cast(VoicePort, entry), row)
        return result
