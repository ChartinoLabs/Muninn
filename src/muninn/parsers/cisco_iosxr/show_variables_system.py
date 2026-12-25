"""Parse IOS-XR show variables system output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_variables_system import (
        ShowVariablesSystemResultWithNulls,
    )


VariableName = Annotated[str, SchemaDoc("System environment variable name.")]


class ShowVariablesSystemResult(TypedDict):
    """Assignments in CLI order per variable, with empty lists for empty assignments."""

    variables: dict[VariableName, list[str]]


@register(OS.CISCO_IOSXR, "show variables system")
class ShowVariablesSystemParser(
    BaseParser[ShowVariablesSystemResult, "ShowVariablesSystemResultWithNulls"]
):
    """Parse show variables system on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVariablesSystemResult:
        """Return variables system data from the CLI output."""
        # A final assignment can itself end in a hash.
        lines = Lines(re.sub(r"(?m)^[ \t]*[^\s=]+#\s*\Z", "", output))
        variables: dict[str, list[str]] = {}
        seen: set[str] = set()
        while lines.line:
            row = lines.require(r"([^\s=]+)=(.*)")
            values = variables.setdefault(row[1], [])
            if row[0] in seen:
                raise ValueError(f"Duplicate assignment: {row[0]}")
            seen.add(row[0])
            if row[2]:
                values.append(row[2])
        if not variables:
            raise ValueError("No system variables")
        return {"variables": variables}
