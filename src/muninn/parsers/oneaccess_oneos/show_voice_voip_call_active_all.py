"""Parse OneAccess OneOS 'show voice voip-call active all' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._voip_calls import (
    Call,
    CallId,
    CallReference,
    calls,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_voice_voip_call_active_all import (
        ShowVoiceVoipCallActiveAllResultWithNulls,
    )


class ShowVoiceVoipCallActiveAllResult(TypedDict):
    """Active VoIP calls by ID and reference."""

    calls: dict[CallId, dict[CallReference, Call]]


@register(OS.ONEACCESS_ONEOS, "show voice voip-call active all")
class ShowVoiceVoipCallActiveAllParser(
    BaseParser[
        ShowVoiceVoipCallActiveAllResult, "ShowVoiceVoipCallActiveAllResultWithNulls"
    ]
):
    """Parse 'show voice voip-call active all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVoiceVoipCallActiveAllResult:
        """Read active VoIP calls by ID and reference."""
        return {"calls": calls(output, cls.command)}
