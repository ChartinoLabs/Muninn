"""Parse IOS-XE QFP bfd datapath session output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import Lines, has_value, table_fields
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_bfd_datapath_session import (  # noqa: E501
        QfpBfdDatapathSessionResultWithNulls,
    )

Discriminator = Annotated[str, SchemaDoc("Local BFD discriminator (LD).")]


class BfdSession(TypedDict, total=False):
    """Remote discriminator, counters, state, flags, and interface."""

    rd: int
    tx: int
    rx: int
    state: str
    pfcadm: str
    interface: str


class QfpBfdDatapathSessionResult(TypedDict):
    """BFD sessions by local discriminator."""

    total_sessions: NotRequired[int]
    sessions: dict[Discriminator, BfdSession]


def _session(lines: Lines, header: str) -> tuple[str, BfdSession]:
    raw = lines.rows.popleft()
    ld, rd, tx, rx, state, flags, name = table_fields(raw, header)
    if not ld.isdecimal() or not any((rd, tx, rx, state, flags, name)):
        raise ValueError(f"Invalid BFD row: {raw}")
    if any(has_value(n) and not n.isdecimal() for n in (rd, tx, rx)):
        raise ValueError(f"Invalid BFD counter: {raw}")
    entry = BfdSession(**counters(rd=rd, tx=tx, rx=rx))
    if has_value(state):
        entry["state"] = state
    # A long state can push PFCADM past the start of a blank interface.
    if not flags and name.isdecimal():
        flags, name = name, ""
    if has_value(flags):
        entry["pfcadm"] = flags
    if not name and (wrapped := lines.take(INTERFACE_NAME)):
        name = wrapped[0]
    if has_value(name):
        entry["interface"] = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    return ld, entry


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature bfd datapath session"
)
class ShowQfpBfdDatapathSessionParser(
    BaseParser[QfpBfdDatapathSessionResult, "QfpBfdDatapathSessionResultWithNulls"]
):
    """Parse QFP bfd datapath session output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.BFD}
    )

    @classmethod
    def parse(cls, output: str) -> QfpBfdDatapathSessionResult:
        """Read the CLI output."""
        # A capture timestamp follows the final prompt.
        body = re.sub(r"\s+--- \d\d:\d\d:\d\d ---\s*$", "", output)
        lines = Lines(body, cls.command)
        total = lines.expect(rf"Total number of session:\s*({NUMBER})")
        header = lines.expect(r"LD\s+RD\s+TX\s+RX\s+State\s+PFCADM\s+Interface")
        sessions: dict[str, BfdSession] = {}
        while lines.rows:
            raw = lines.next_line
            identifier, session = _session(lines, header[0])
            add(sessions, identifier, session, raw)
        if not sessions and total[1] != "0":
            raise ValueError("Missing BFD sessions")
        return QfpBfdDatapathSessionResult(
            sessions=sessions, **counters(total_sessions=total[1])
        )
