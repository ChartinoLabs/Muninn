"""Parse IOS-XE 'show iox-service' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import is_placeholder, system_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_iox_service import ShowIoxServiceResultWithNulls


ServiceName = Annotated[str, SchemaDoc("IOx service name in parentheses.")]
DaemonName = Annotated[str, SchemaDoc("Infrastructure daemon name.")]


class Daemon(TypedDict):
    """Daemon status and version when printed."""

    status: str
    version: NotRequired[str]


class ShowIoxServiceResult(TypedDict):
    """IOx service, daemon, and redundancy status."""

    services: dict[ServiceName, str]
    daemons: NotRequired[dict[DaemonName, Daemon]]
    redundancy_status: NotRequired[str]
    sync_status: NotRequired[str]
    last_application_sync_time: NotRequired[str]


_FIELDS = {
    "Redundancy Status": "redundancy_status",
    "Sync status": "sync_status",
    "Last application sync time": "last_application_sync_time",
}


def _row(line: str, result: dict) -> None:
    label, sep, value = line.partition(":")
    label, value = label.strip(), value.strip()
    if not sep or not value:
        raise ValueError(f"Invalid IOx row: {line}")
    if match := re.fullmatch(r"IOx service \((.+)\)", label):
        if match[1] in result["services"]:
            raise ValueError(f"Duplicate service: {line}")
        result["services"][match[1]] = value
    elif match := re.fullmatch(r"(Libvirtd|Dockerd)(?:\s+(\S+))?", label):
        daemons = result.setdefault("daemons", {})
        if match[1] in daemons:
            raise ValueError(f"Duplicate daemon: {line}")
        entry = daemons[match[1]] = Daemon(status=value)
        if match[2] and not is_placeholder(match[2]):
            entry["version"] = match[2]
    elif label in _FIELDS and _FIELDS[label] not in result:
        if not is_placeholder(value):
            result[_FIELDS[label]] = value
    else:
        raise ValueError(f"Unexpected IOx row: {line}")


@register(OS.CISCO_IOSXE, "show iox-service")
class ShowIoxServiceParser(
    BaseParser[ShowIoxServiceResult, "ShowIoxServiceResultWithNulls"]
):
    """Parse 'show iox-service' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowIoxServiceResult:
        """Read each service or daemon status once."""
        result: dict = {"services": {}}
        for line in system_lines(output, cls.command):
            if line == "IOx Infrastructure Summary:" or SEPARATOR_DASH_RE.fullmatch(
                line
            ):
                continue
            _row(line, result)
        if not result["services"]:
            raise ValueError("Missing IOx services")
        return cast(ShowIoxServiceResult, result)
