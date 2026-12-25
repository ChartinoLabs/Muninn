"""Parse NX-OS 'show boot' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_boot import ShowBootResultWithNulls

Supervisor = Annotated[str, SchemaDoc("Supervisor label, such as sup-1.")]


class BootVariables(TypedDict, total=False):
    """Boot images and POAP state for one supervisor."""

    kickstart: str
    system: str
    boot_poap: str


class BootSection(TypedDict):
    """Supervisor variables and explicit module boot status."""

    supervisors: dict[Supervisor, BootVariables]
    module_boot_variable_set: NotRequired[bool]


class ShowBootResult(TypedDict, total=False):
    """Current and next-reload boot settings."""

    current: BootSection
    next_reload: BootSection


_SECTIONS = {
    "Current Boot Variables:": "current",
    "Boot Variables on next reload:": "next_reload",
}


def _variable(variables: BootVariables | None, line: str) -> None:
    if variables is None:
        raise ValueError(f"Missing supervisor for {line}")
    if image := re.fullmatch(r"(kickstart|system) variable =\s*(.*)", line):
        field, value = image.groups()
    elif poap := re.fullmatch(r"Boot POAP (.+)", line):
        field, value = "boot_poap", poap[1]
    else:
        raise ValueError(f"Unknown boot variable: {line}")
    if not placeholder(value):
        insert(cast(dict[str, str], variables), field, value, line)


@register(OS.CISCO_NXOS, "show boot")
class ShowBootParser(BaseParser[ShowBootResult, "ShowBootResultWithNulls"]):
    """Parse 'show boot'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBootResult:
        """Read the CLI output."""
        sections: dict[str, BootSection] = {}
        section: BootSection | None = None
        variables: BootVariables | None = None
        for line in lines(output, r"show boot"):
            if line in _SECTIONS:
                section = {"supervisors": {}}
                insert(sections, _SECTIONS[line], section, line)
                variables = None
            elif section is None:
                raise ValueError(f"Missing boot section for {line}")
            elif re.fullmatch(r"sup-\d+", line):
                variables = {}
                insert(section["supervisors"], line, variables, line)
            elif line == "No module boot variable set":
                if "module_boot_variable_set" in section:
                    raise ValueError(f"Duplicate module status: {line}")
                section["module_boot_variable_set"] = False
                variables = None
            else:
                _variable(variables, line)
        if not sections or not all(s["supervisors"] for s in sections.values()):
            raise ValueError("No supervisor boot variables")
        return cast(ShowBootResult, sections)
