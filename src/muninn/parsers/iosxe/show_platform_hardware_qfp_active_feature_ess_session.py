"""Parse IOS-XE QFP ess session output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, sparse_row
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_ess_session import (  # noqa: E501
        QfpEssSessionResultWithNulls,
    )

SessionId = Annotated[str, SchemaDoc("ESS session ID.")]


class EssSession(TypedDict, total=False):
    """Session type, segment identifiers and types, and feature flags."""

    type: str
    segment1: str
    segment_type1: str
    segment2: str
    segment_type2: str
    feature: str
    other: str


class QfpEssSessionResult(TypedDict):
    """Current ESS and TC flow counts and sessions."""

    current_sessions: NotRequired[int]
    current_tc_flows: NotRequired[int]
    sessions: dict[SessionId, EssSession]


def _session(row: re.Match[str]) -> EssSession:
    values = row.groupdict()
    # The all-dash feature mask reports no feature codes.
    if not values["feature"].strip("-"):
        del values["feature"]
    return cast(EssSession, {k: v for k, v in values.items() if v and has_value(v)})


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature ess session")
class ShowQfpEssSessionParser(
    BaseParser[QfpEssSessionResult, "QfpEssSessionResultWithNulls"]
):
    """Parse QFP ess session output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> QfpEssSessionResult:
        """Read the CLI output."""
        # Preserve leading padding on the right-aligned session ID until
        # sparse_row has marked any empty segments before Feature and Other.
        body = "\n".join(
            sparse_row(row, (10, 18, 37, 46, 65, 74, 82))
            if row.lstrip()[:1].isdigit()
            else row
            for row in output.splitlines()
        )
        lines = Lines(body, cls.command)
        count = lines.expect(rf"Current number sessions:\s*({NUMBER})")
        flows = lines.expect(rf"Current number TC flow:\s*({NUMBER})")
        lines.expect(r"Feature Type: .+")
        lines.expect(
            r"Session\s+Type\s+Segment1\s+SegType1\s+Segment2\s+SegType2\s+Feature\s+Other"
        )
        lines.expect(SEPARATOR_DASH)
        sessions: dict[str, EssSession] = {}
        while lines.rows:
            row = lines.expect(
                rf"(\d+)\s+(?P<type>{CELL})\s+(?P<segment1>{CELL})\s+"
                rf"(?P<segment_type1>{CELL})\s+(?P<segment2>{CELL})\s+"
                rf"(?P<segment_type2>{CELL})\s+(?P<feature>{CELL})(?:\s+(?P<other>.+))?"
            )
            add(sessions, row[1], _session(row), row[0])
        if not sessions and count[1] != "0":
            raise ValueError("Missing ESS sessions")
        return QfpEssSessionResult(
            sessions=sessions,
            **counters(current_sessions=count[1], current_tc_flows=flows[1]),
        )
