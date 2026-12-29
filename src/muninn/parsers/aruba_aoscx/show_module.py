"""Parse Aruba AOS-CX 'show module' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    blocks,
    cells,
    columns,
    insert,
    lines,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_module import ShowModuleResultWithNulls


ModuleName = Annotated[str, SchemaDoc("Module name within this module table.")]


class Module(TypedDict, total=False):
    """Product details and status for one module."""

    product_number: str
    description: str
    serial_number: str
    status: str


class ShowModuleResult(TypedDict, total=False):
    """Management and line modules are separate inventories."""

    management_modules: dict[ModuleName, Module]
    line_modules: dict[ModuleName, Module]


_SECTION = re.compile(r"(Management|Line) Modules")
_HEADER = "Name Number Description Number Status"


def _modules(group: list[str]) -> dict[str, Module]:
    if not group or group[0].split() != ["Product", "Serial"]:
        raise ValueError(f"Missing module labels: {group[:1]}")
    modules: dict[str, Module] = {}
    for row in table(group[1:], _HEADER):
        name, *values = columns(row, group[1])
        if not re.fullmatch(r"\d+/\d+", name) or not any(values):
            raise ValueError(f"Invalid module row: {row}")
        data = cells(
            row, ("product_number", "description", "serial_number", "status"), values
        )
        insert(modules, name, cast(Module, data), row)
    return modules


@register(OS.ARUBA_AOSCX, "show module")
class ShowModuleParser(BaseParser[ShowModuleResult, "ShowModuleResultWithNulls"]):
    """Parse 'show module'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowModuleResult:
        """Read management and line module tables separately."""
        sections: dict[str, dict[str, Module]] = {}
        for match, group in blocks(lines(output, cls.command), _SECTION):
            insert(sections, match[1].lower() + "_modules", _modules(group), match[0])
        return cast(ShowModuleResult, sections)
