"""Parse ``request nms all status`` on a Cisco SD-WAN Manager."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.request_nms_all_status import (
        RequestNmsAllStatusResultWithNulls,
    )

ServiceName = Annotated[str, SchemaDoc("Manager service name.")]


class NmsService(TypedDict):
    """One Manager (NMS) service."""

    enabled: NotRequired[bool]
    status: NotRequired[str]
    pid: NotRequired[int]
    running_seconds: NotRequired[int]
    native_metrics_status: NotRequired[str]
    server_load_metrics_status: NotRequired[str]


class RequestNmsAllStatusResult(TypedDict):
    """Manager services keyed by name."""

    services: dict[ServiceName, NmsService]


_STATUS_RE = re.compile(
    r"^(?P<status>[a-z][a-z ]*?)(?:\s+PID:(?P<pid>\d+)\s+for\s+(?P<seconds>\d+)s)?\s*$"
)


@register(OS.CISCO_VIPTELA, "request nms all status")
class RequestNmsAllStatusParser(
    BaseParser[RequestNmsAllStatusResult, "RequestNmsAllStatusResultWithNulls"]
):
    """Read whether each Manager service is enabled and running, with PID and age.

    ``request nms all status`` only reports; it changes nothing.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> RequestNmsAllStatusResult:
        """A service name line, then indented ``Key: value`` lines."""
        found: dict[str, dict[str, object]] = {}
        current: dict[str, object] | None = None
        for line in output.splitlines():
            if line.strip() and not line[0].isspace():
                current = found.setdefault(line.strip(), {})
                continue
            match = re.match(r"^\s+([A-Za-z][\w -]*?):\s+(.*?)\s*$", line)
            if current is None or not match:
                continue
            key, value = match[1], match[2]
            if key == "Enabled" and value.lower() in {"true", "false"}:
                current["enabled"] = value.lower() == "true"
            elif key == "Status" and (status := _STATUS_RE.match(value)):
                current["status"] = status["status"]
                if status["pid"]:
                    current["pid"] = int(status["pid"])
                    current["running_seconds"] = int(status["seconds"])
            elif key == "Native metrics status":
                current["native_metrics_status"] = value
            elif key == "Server-load metrics status":
                current["server_load_metrics_status"] = value
        services = {
            name: cast("NmsService", fields) for name, fields in found.items() if fields
        }
        if not services:
            raise ValueError("No NMS services in the output")
        return RequestNmsAllStatusResult(services=services)
