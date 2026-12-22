"""Parse IOS-XR show variables boot."""

import re
import shlex
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_variables_boot import BootVariablesWithNulls

VariableName = Annotated[str, SchemaDoc("Boot variable name.")]


class BootVariables(TypedDict):
    """Kernel arguments preserving repeated options."""

    variables: dict[VariableName, list[str]]
    flags: NotRequired[list[str]]


@register(OS.CISCO_IOSXR, "show variables boot")
class ShowVariablesBootParser(BaseParser[BootVariables, "BootVariablesWithNulls"]):
    """Parse show variables boot."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> BootVariables:
        """Read IOS-XR variables boot output."""
        variables: dict[str, list[str]] = {}
        flags: list[str] = []
        for raw in output.splitlines():
            if not raw.strip().startswith("root=") and not (
                variables and re.match(r"^\s*(?:[\w.-]+\s+)*[\w.-]+=", raw)
            ):
                continue
            for token in shlex.split(raw):
                key, sep, value = token.partition("=")
                if not sep:
                    flags.append(key)
                elif value:
                    variables.setdefault(key, []).append(value)
        if not variables:
            raise ValueError("Missing boot variables")
        result = BootVariables(variables=variables)
        if flags:
            result["flags"] = flags
        return result
