"""Parse IOS-XE show sdwan appqoe service-chain status output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_service_chain_status import (
        ShowSdwanAppqoeServiceChainStatusResultWithNulls,
    )

ServiceName = Annotated[str, SchemaDoc("Service name in the service chain.")]


class Service(TypedDict):
    """Connection state for one service."""

    state: NotRequired[str]


class ShowSdwanAppqoeServiceChainStatusResult(TypedDict):
    """State of each service in the chain."""

    services: dict[ServiceName, Service]


@register(OS.CISCO_IOSXE, "show sdwan appqoe service-chain status")
class ShowSdwanAppqoeServiceChainStatusParser(
    BaseParser[
        ShowSdwanAppqoeServiceChainStatusResult,
        "ShowSdwanAppqoeServiceChainStatusResultWithNulls",
    ]
):
    """Parse show sdwan appqoe service-chain status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeServiceChainStatusResult:
        """Read show sdwan appqoe service-chain status output."""
        # A long service name can push its state onto the next line.
        output = re.sub(
            r"(?m)^(.{16,} Connection)[ \t]*\r?\n[ \t]{20,}(?=\S)", r"\1  ", output
        )
        lines = Lines(output, cls.command)
        lines.expect(r"Service\s+State")
        lines.expect(r"-+\s+-+")
        services: dict[str, Service] = {}
        while lines.rows:
            row = lines.expect(r"(.+?\s+Connection)(?:\s+(.+))?")
            name = " ".join(row[1].split())
            entry = Service()
            if row[2] and not is_placeholder(row[2]):
                entry["state"] = row[2]
            add(services, name, entry, row[0])
        if not services:
            raise ValueError("Missing service chain states")
        return ShowSdwanAppqoeServiceChainStatusResult(services=services)
