"""Parse IOS-XR show event manager environment output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import integers
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_event_manager_environment import (
        ShowEventManagerEnvironmentResultWithNulls,
    )


VariableName = Annotated[str, SchemaDoc("Event manager environment variable name.")]


class EnvironmentEntry(TypedDict):
    """Number and text assigned to an environment variable."""

    number: NotRequired[int]
    value: NotRequired[str]


class ShowEventManagerEnvironmentResult(TypedDict):
    """Event manager variables by name."""

    variables: dict[VariableName, EnvironmentEntry]


@register(OS.CISCO_IOSXR, "show event manager environment")
class ShowEventManagerEnvironmentParser(
    BaseParser[
        ShowEventManagerEnvironmentResult, "ShowEventManagerEnvironmentResultWithNulls"
    ]
):
    """Parse show event manager environment on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowEventManagerEnvironmentResult:
        """Return event manager environment data from the CLI output."""
        lines = Lines(without_prompt(output))
        heading = lines.require(r"No\.\s+Name\s+Value")
        variables: dict[str, EnvironmentEntry] = {}
        while lines.line:
            row = lines.require(r"(\S+)\s+(\S+)(?:\s+(.+))?")
            check_new(variables, row[2], row[0])
            entry = cast(EnvironmentEntry, integers(row[0], number=row[1]))
            value = row[3]
            if not value and row.end(2) >= heading[0].index("Value") and lines.indent:
                value = lines.require(".+")[0]
            if value and not placeholder(value):
                entry["value"] = value
            variables[row[2]] = entry
        if not variables:
            raise ValueError("No event manager variables")
        return {"variables": variables}
