"""Parse IOS-XE 'show app-hosting list' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import system_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_app_hosting_list import (
        ShowAppHostingListResultWithNulls,
    )


AppId = Annotated[str, SchemaDoc("Application ID.")]


class ShowAppHostingListResult(TypedDict):
    """Application state by ID."""

    applications: dict[AppId, str]


def _application(line: str, column: int) -> tuple[str, str]:
    match = re.fullmatch(r"(\S+)\s+(.+)", line)
    if not match or match.start(2) < column:
        raise ValueError(f"Invalid application: {line}")
    return match[1], match[2]


@register(OS.CISCO_IOSXE, "show app-hosting list")
class ShowAppHostingListParser(
    BaseParser[ShowAppHostingListResult, "ShowAppHostingListResultWithNulls"]
):
    """Parse 'show app-hosting list' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowAppHostingListResult:
        """Read the application ID and state columns."""
        apps: dict[str, str] = {}
        lines = iter(system_lines(output, cls.command, aligned=True))
        header = next(lines, "")
        if header.split() != ["App", "id", "State"]:
            raise ValueError(f"Invalid application header: {header}")
        column = header.index("State")
        for line in lines:
            if SEPARATOR_DASH_RE.fullmatch(line.strip()):
                continue
            if len(line) >= column and len(line.split()) == 1:
                continuation = next(lines, "")
                if continuation[:column].strip():
                    raise ValueError(
                        f"Invalid wrapped application: {line} / {continuation}"
                    )
                line += continuation
            app, state = _application(line.strip(), column)
            if app in apps:
                raise ValueError(f"Duplicate application: {line}")
            apps[app] = state
        if not apps:
            raise ValueError("Missing applications")
        return ShowAppHostingListResult(applications=apps)
