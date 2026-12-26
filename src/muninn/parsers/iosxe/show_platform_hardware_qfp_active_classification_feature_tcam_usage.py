"""Parse IOS-XE QFP classification TCAM usage."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, counter_value
from ._security import table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_classification_feature_tcam_usage import (  # noqa: E501
        ShowQfpClassificationTcamUsageResultWithNulls,
    )


Client = Annotated[str, SchemaDoc("TCAM client name.")]
ClientId = Annotated[str, SchemaDoc("TCAM client ID.")]


class Usage(TypedDict, total=False):
    """VMR and cell usage for a client."""

    vmr_160bit: int
    vmr_320bit: int
    total_cells: int
    total_percent: int


class ShowQfpClassificationTcamUsageResult(TypedDict):
    """TCAM usage by client and ID."""

    clients: dict[Client, dict[ClientId, Usage]]


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active classification feature tcam-usage",
)
class ShowQfpClassificationTcamUsageParser(
    BaseParser[
        ShowQfpClassificationTcamUsageResult,
        "ShowQfpClassificationTcamUsageResultWithNulls",
    ]
):
    """Parse QFP classification TCAM usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpClassificationTcamUsageResult:
        """Read classification TCAM usage from the CLI output."""
        lines = cli_lines(output)
        if (
            len(lines) < 3
            or " ".join(lines[0].split())
            != "Client Id 160bitVMR 320bitVMR Total Cell Total%"
            or not SEPARATOR_DASH_RE.fullmatch(lines[1])
        ):
            raise ValueError(f"Invalid TCAM table: {lines[:2]}")
        clients: dict[str, dict[str, Usage]] = {}
        heading = re.sub(r"Total\s+Cell", lambda m: "_" * len(m[0]), lines[0])
        start = heading.index("Id")
        rows = iter(lines[2:])
        for line in rows:
            if len(line) >= start and re.fullmatch(r"\S+", line):
                line += " " + next(rows, "")
            if (
                len(line) > start
                and not any(c.isspace() for c in line[:start])
                and line[start].isdigit()
                and len(line.split()) == 5
            ):
                line = line[:start] + " " + line[start:]
            client, client_id, *cells = table_fields(line, heading)
            if not client or not client_id.isdecimal():
                raise ValueError(f"Invalid TCAM usage: {line}")
            keys = ("vmr_160bit", "vmr_320bit", "total_cells", "total_percent")
            usage = {
                key: number
                for key, cell in zip(keys, cells, strict=True)
                if (number := counter_value(cell, line)) is not None
            }
            add(clients.setdefault(client, {}), client_id, cast(Usage, usage), line)
        return {"clients": clients}
