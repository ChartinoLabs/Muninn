"""Parse IOS-XE show hw-module subslot oir output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hw_module_subslot_oir import (
        ShowHwModuleSubslotOirResultWithNulls,
    )

Subslot = Annotated[str, SchemaDoc("Subslot path.")]


class Module(TypedDict, total=False):
    """Module identification and OIR status."""

    model: str
    operational_status: str


class ShowHwModuleSubslotOirResult(TypedDict):
    """Installed modules by subslot."""

    subslots: dict[Subslot, Module]


@register(
    OS.CISCO_IOSXE,
    r"show hw-module subslot (?P<subslot>\d+/\d+) oir",
    doc_template="show hw-module subslot <subslot> oir",
)
class ShowHwModuleSubslotOirParser(
    BaseParser[ShowHwModuleSubslotOirResult, "ShowHwModuleSubslotOirResultWithNulls"]
):
    """Parse show hw-module subslot oir on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowHwModuleSubslotOirResult:
        """Read module rows, including multiword states."""
        subslots: dict[str, Module] = {}
        output = re.sub(
            r"(?m)^(subslot\s+\d+/\d+[ \t]+\S+)[ \t]*\r?\n[ \t]{40,}(?=\S)",
            r"\1 ",
            output,
        )
        lines = Lines("\n".join(cli_lines(output)))
        header = lines.expect(r"Module\s+Model\s+Operational Status")
        status_start = header[0].index("Operational")
        lines.take(r"[- ]+")
        for line in lines.rows:
            match = re.fullmatch(r"subslot\s+(\d+/\d+)(?:\s+(.+))?", line)
            if not match:
                raise ValueError(f"Invalid module row: {line}")
            entry = Module()
            model, status = "", match[2] or ""
            if status and match.start(2) < status_start:
                model, _, status = status.partition(" ")
            if reported(model):
                entry["model"] = model
            if reported(status.strip()):
                entry["operational_status"] = status.strip()
            add(subslots, match[1], entry, match[0])
        if not subslots:
            raise ValueError("No subslots found")
        return {"subslots": subslots}
