"""Parse IOS-XE 'show romvar' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_romvar import ShowRomvarResultWithNulls


VariableName = Annotated[
    str, SchemaDoc("ROMMON variable name, including the special key '?'.")
]


class ShowRomvarResult(TypedDict):
    """ROMMON variable assignments and the switch role when present."""

    switch_role: NotRequired[str]
    variables: dict[VariableName, str | int]


_ASSIGNMENT = re.compile(r"(\w+|\?)\s*=\s*(.*)")


def _variable(line: str) -> tuple[str, str | int | None]:
    match = _ASSIGNMENT.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid ROMMON assignment: {line}")
    key, value = match.groups()
    if value.startswith('"'):
        if len(value) < 2 or not value.endswith('"'):
            raise ValueError(f"Unclosed ROMMON value: {line}")
        value = value[1:-1]
    if is_unset(value):
        return key, None
    if key == "RMI_INTERFACE_NAME":
        value = canonical_interface_name(value, os=OS.CISCO_IOSXE)
    if key in {"ABNORMAL_RESET_COUNT", "ROMMON_AUTOBOOT_ATTEMPT"} and value.isdecimal():
        return key, int(value)
    return key, value


@register(
    OS.CISCO_IOSXE,
    r"show romvar switch (?P<switch>\d+)",
    doc_template="show romvar switch <switch>",
)
@register(OS.CISCO_IOSXE, "show romvar")
class ShowRomvarParser(BaseParser[ShowRomvarResult, "ShowRomvarResultWithNulls"]):
    """Parse 'show romvar' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRomvarResult:
        """Keep assignments intact after the first equals sign."""
        result = ShowRomvarResult(variables={})
        seen: set[str] = set()
        heading = False
        for raw in output_lines(output, r"romvar(?: switch \d+)?"):
            line = raw.strip()
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if not heading:
                if match := re.fullmatch(r"ROMMON variables for (.+) Switch", line):
                    result["switch_role"] = match[1]
                elif line != "ROMMON variables:":
                    raise ValueError(f"Invalid ROMMON heading: {line}")
                heading = True
                continue
            key, value = _variable(line)
            if key in seen:
                raise ValueError(f"Duplicate ROMMON assignment: {line}")
            seen.add(key)
            if value is not None:
                result["variables"][key] = value
        if not seen:
            raise ValueError("No ROMMON variables")
        return result
