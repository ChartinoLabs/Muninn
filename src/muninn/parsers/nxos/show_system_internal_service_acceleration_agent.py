"""Parse NX-OS service acceleration application state."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert
from muninn.parsers.nxos._fields import table_lines
from muninn.parsers.nxos._routing import present
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_internal_service_acceleration_agent import (
        ShowSystemInternalServiceAccelerationAgentResultWithNulls,
    )


AppName = Annotated[str, SchemaDoc("Application name.")]


class Application(TypedDict, total=False):
    """State when reported for this application."""

    state: str


class ShowSystemInternalServiceAccelerationAgentResult(TypedDict):
    """Agent state by application name."""

    applications: dict[AppName, Application]


@register(OS.CISCO_NXOS, "show system internal service-acceleration agent status")
class ShowSystemInternalServiceAccelerationAgentParser(
    BaseParser[
        ShowSystemInternalServiceAccelerationAgentResult,
        "ShowSystemInternalServiceAccelerationAgentResultWithNulls",
    ]
):
    """Parse service acceleration application state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemInternalServiceAccelerationAgentResult:
        """Parse the CLI output."""
        rows = table_lines(
            output,
            "show system internal service-acceleration agent status",
            identifier=r"\w[\w.-]{39,}",
        )
        header = next(rows, "")
        if header.split() != ["App", "Name", "State"]:
            raise ValueError(f"Invalid application heading: {header}")
        apps: dict[str, Application] = {}
        for row in rows:
            m = re.fullmatch(r"(\S+)\s+(.+)", row)
            if not m or (
                m.start(2) == m.end(1) + 1 and m.start(2) < header.index("State") - 2
            ):
                raise ValueError(f"Invalid application: {row}")
            app: Application = {}
            if present(m[2]):
                app["state"] = m[2]
            insert(apps, m[1], app, row)
        if not apps:
            raise ValueError("Missing application states")
        return {"applications": apps}
