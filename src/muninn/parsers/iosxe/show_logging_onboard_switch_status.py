"""Parse 'show logging onboard switch <switch> status' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import named_blocks, read_fields
from muninn.parsers.iosxe._logging_onboard import table_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_switch_status import (
        ShowLoggingOnboardSwitchStatusResultWithNulls,
    )

ApplicationName = Annotated[str, SchemaDoc("OBFL application name.")]


class ApplicationStatus(TypedDict, total=False):
    """Log path and CLI enable status."""

    path: str
    cli_enable_status: str


class ShowLoggingOnboardSwitchStatusResult(TypedDict):
    """Onboard logging status by application."""

    applications: dict[ApplicationName, ApplicationStatus]


@register(
    OS.CISCO_IOSXE,
    r"show logging onboard switch (?P<switch>\S+) status",
    doc_template="show logging onboard switch <switch> status",
)
class ShowLoggingOnboardSwitchStatusParser(
    BaseParser[
        ShowLoggingOnboardSwitchStatusResult,
        "ShowLoggingOnboardSwitchStatusResultWithNulls",
    ]
):
    """Read application status blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardSwitchStatusResult:
        """Keep the printed status of each application."""
        lines = table_rows(output, "OBFL Application Status")
        applications: dict[str, ApplicationStatus] = {}
        for name, rows in named_blocks(lines, re.compile(r"Application (.+):")).items():
            fields = read_fields(
                rows,
                {"Path": "path", "Cli enable status": "cli_enable_status"},
                set(),
                strict=True,
            )
            if not rows:
                raise ValueError(f"Missing status fields for Application {name}")
            applications[name] = cast(ApplicationStatus, fields)
        return {"applications": applications}
