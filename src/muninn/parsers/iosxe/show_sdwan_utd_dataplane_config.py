"""Parse IOS-XE UTD dataplane settings by context."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import cli_lines, named_blocks
from ._sdwan import read_properties

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_utd_dataplane_config import (
        ShowSdwanUtdDataplaneConfigResultWithNulls,
    )


ContextId = Annotated[str, SchemaDoc("UTD dataplane context number.")]


class Context(TypedDict):
    """Engine, redirection, and inspection settings for a UTD context."""

    context_flag: NotRequired[int]
    engine: NotRequired[str]
    state: NotRequired[str]
    sn_redirect: NotRequired[str]
    redirect_type: NotRequired[str]
    threat_inspection: NotRequired[str]
    defense_mode: NotRequired[str]
    domain_filtering: NotRequired[str]
    url_filtering: NotRequired[str]
    all_interface: NotRequired[str]
    file_inspection: NotRequired[str]


class ShowSdwanUtdDataplaneConfigResult(TypedDict):
    """Dataplane settings by context ID."""

    contexts: dict[ContextId, Context]


_FORMATS = {
    "context-flag": "number",
    "engine": "token",
    "state": "token",
    "sn-redirect": "token",
    "redirect-type": "token",
    "threat-inspection": "token",
    "defense-mode": "token",
    "domain-filtering": "token",
    "url-filtering": "token",
    "all-interface": "token",
    "file-inspection": "token",
}


def _context(lines: list[str]) -> Context:
    rows = deque(lines)
    fields = read_properties(rows, _FORMATS)
    if rows or not fields:
        raise ValueError(f"Invalid dataplane settings: {list(rows)}")
    return cast(Context, fields)


@register(OS.CISCO_IOSXE, "show sdwan utd dataplane config")
class ShowSdwanUtdDataplaneConfigParser(
    BaseParser[
        ShowSdwanUtdDataplaneConfigResult, "ShowSdwanUtdDataplaneConfigResultWithNulls"
    ]
):
    """Parse UTD dataplane settings by context."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanUtdDataplaneConfigResult:
        """Read each context independently."""
        contexts = named_blocks(
            cli_lines(output), re.compile(r"utd-dp config context (\d+)")
        )
        return ShowSdwanUtdDataplaneConfigResult(
            contexts={key: _context(rows) for key, rows in contexts.items()}
        )
