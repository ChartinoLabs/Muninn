"""Parse 'show virtual-service core' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert, named_rows
from ._tables import raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_virtual_service_core import (
        ShowVirtualServiceCoreResultWithNulls,
    )


ServiceName = Annotated[str, SchemaDoc("Virtual service name.")]
ProcessName = Annotated[str, SchemaDoc("Process that produced the core.")]
ProcessId = Annotated[str, SchemaDoc("Process ID.")]


class ShowVirtualServiceCoreResult(TypedDict):
    """Core timestamps grouped by virtual service, process name, and PID."""

    virtual_services: dict[ServiceName, dict[ProcessName, dict[ProcessId, str]]]


@register(
    OS.CISCO_NXOS,
    r"show virtual-service core(?: name (?P<name>[^\s|]+))?",
    doc_template="show virtual-service core [name <name>]",
)
class ShowVirtualServiceCoreParser(
    BaseParser[ShowVirtualServiceCoreResult, "ShowVirtualServiceCoreResultWithNulls"]
):
    """Parse 'show virtual-service core' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVirtualServiceCoreResult:
        """Parse the CLI output."""
        rows = raw_lines(output)
        if (
            not rows
            or " ".join(rows[0].split())
            != "Virtual-Service Process-name PID Date(Year-Month-Day Time)"
        ):
            raise ValueError(f"Invalid core table: {rows[:1]}")
        result = ShowVirtualServiceCoreResult(virtual_services={})
        for name, row, skip in named_rows(
            rows[1:], rows[0].index("Process-name"), rows[0].index("PID")
        ):
            row = name + " " + " ".join(row[skip:].split())
            match = re.fullmatch(
                r"(\S+) (\S+) (\d+) (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", row
            )
            if not match:
                raise ValueError(f"Invalid virtual service core: {row}")
            processes = result["virtual_services"].setdefault(match[1], {})
            insert(processes.setdefault(match[2], {}), match[3], match[4], row)
        if not result["virtual_services"]:
            raise ValueError("Missing virtual service cores")
        return result
