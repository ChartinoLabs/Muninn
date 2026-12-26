"""Parse IOS-XE NAT QFP client statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, counter_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_nat_fp_active_cpp_stats import (
        ShowPlatformSoftwareNatFpActiveCppStatsResultWithNulls,
    )


Client = Annotated[str, SchemaDoc("NAT QFP client or operation group.")]


class ClientCounters(TypedDict, total=False):
    """Counters printed for a single client."""

    add: int
    upd: int
    delete: int
    ack: int
    err: int
    set: int
    clr: int
    notify: int
    req: int
    ret: int
    est: int
    term: int
    enable: int
    disable: int
    query: int
    reply: int


class ShowPlatformSoftwareNatFpActiveCppStatsResult(TypedDict):
    """Statistics grouped by the printed client label."""

    clients: dict[Client, ClientCounters]


_COUNTERS = {
    key: key
    for key in (
        "add",
        "upd",
        "ack",
        "err",
        "set",
        "clr",
        "notify",
        "req",
        "ret",
        "est",
        "term",
        "enable",
        "disable",
        "query",
        "reply",
    )
}
_COUNTERS["del"] = "delete"
_ROW = re.compile(r"(.+?)\s+(\w+:.*)")


@register(OS.CISCO_IOSXE, "show platform software nat fp active cpp-stats")
class ShowPlatformSoftwareNatFpActiveCppStatsParser(
    BaseParser[
        ShowPlatformSoftwareNatFpActiveCppStatsResult,
        "ShowPlatformSoftwareNatFpActiveCppStatsResultWithNulls",
    ]
):
    """Parse NAT QFP client statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareNatFpActiveCppStatsResult:
        """Separate multiword group names from comma-separated counters."""
        lines = cli_lines(output)
        if len(lines) < 2 or lines[0] != "Dump NAT QFP client stats":
            raise ValueError("Expected NAT QFP client statistics")
        clients: dict[str, ClientCounters] = {}
        for line in lines[1:]:
            row = _ROW.fullmatch(line)
            if not row:
                raise ValueError(f"Invalid NAT statistics row: {line}")
            try:
                counters = counter_fields([row[2]], _COUNTERS)
            except ValueError as error:
                raise ValueError(f"Invalid NAT counters: {line}") from error
            add(clients, row[1], cast(ClientCounters, counters), line)
        return {"clients": clients}
