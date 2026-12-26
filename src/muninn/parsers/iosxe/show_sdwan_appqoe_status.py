"""Parse IOS-XE show sdwan appqoe status output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_status import (
        ShowSdwanAppqoeStatusResultWithNulls,
    )

ServiceName = Annotated[str, SchemaDoc("AppQoE service name.")]


class ServiceStatus(TypedDict):
    """Service health and any reported error."""

    status: NotRequired[str]
    error: NotRequired[str]


class ShowSdwanAppqoeStatusResult(TypedDict):
    """Overall and per-service health."""

    appqoe_status: NotRequired[str]
    service_status: NotRequired[dict[ServiceName, ServiceStatus]]


@register(OS.CISCO_IOSXE, "show sdwan appqoe status")
class ShowSdwanAppqoeStatusParser(
    BaseParser[ShowSdwanAppqoeStatusResult, "ShowSdwanAppqoeStatusResultWithNulls"]
):
    """Parse show sdwan appqoe status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeStatusResult:
        """Read show sdwan appqoe status output."""
        lines = Lines(output, cls.command)
        result = ShowSdwanAppqoeStatusResult()
        if status := lines.value(r"APPQOE Status\s*:\s*(.*)"):
            result["appqoe_status"] = status
        if lines.take(r"Service Status\s*:"):
            services: dict[str, ServiceStatus] = {}
            while lines.rows:
                row = lines.expect(
                    r"(?!(?:Error|Service Status|APPQOE Status)\s*:)([^:]+?)\s*:\s*(.*)"
                )
                entry = ServiceStatus()
                if not is_placeholder(row[2]):
                    entry["status"] = row[2]
                if error := lines.value(r"Error\s*:\s*(.*)"):
                    entry["error"] = error
                add(services, row[1], entry, row[0])
            if not services:
                raise ValueError("Missing service status")
            result["service_status"] = services
        lines.finish()
        if not result:
            raise ValueError("No AppQoE status")
        return result
