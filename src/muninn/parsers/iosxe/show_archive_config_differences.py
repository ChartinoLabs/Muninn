"""Summarize IOS-XE contextual configuration differences without storing config."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_archive_config_differences import (
        ShowArchiveConfigDifferencesResultWithNulls,
    )


class ShowArchiveConfigDifferencesResult(TypedDict):
    """Counts in the direction of the comparison printed by IOS-XE."""

    added_lines: int
    removed_lines: int


_FILE = r"(?!(?:all|detail|summary|vrf|interface|differences)(?: |$))[^\s|]+"


@register(
    OS.CISCO_IOSXE,
    rf"show archive config differences (?P<file1>{_FILE})(?: (?P<file2>{_FILE}))?",
    doc_template="show archive config differences <file1> [<file2>]",
)
@register(OS.CISCO_IOSXE, "show archive config differences")
class ShowArchiveConfigDifferencesParser(
    BaseParser[
        ShowArchiveConfigDifferencesResult,
        "ShowArchiveConfigDifferencesResultWithNulls",
    ]
):
    """Count signed lines, including repeated changes in different contexts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowArchiveConfigDifferencesResult:
        """Ignore unsigned context lines and never retain command operands."""
        _, header, body = output.partition("!Contextual Config Diffs:")
        if not header:
            msg = "Missing contextual configuration diff header"
            raise ValueError(msg)
        markers = [line.lstrip()[:1] for line in body.splitlines()]
        return {"added_lines": markers.count("+"), "removed_lines": markers.count("-")}
