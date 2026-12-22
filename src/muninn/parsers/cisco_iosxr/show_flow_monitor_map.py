"""Parse IOS XR show flow monitor-map <map>."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._flow import fields as _fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_flow_monitor_map import (
        ShowFlowMonitorMapResultWithNulls,
    )

MonitorName = Annotated[str, SchemaDoc("Flow monitor name.")]


class MonitorMap(TypedDict, total=False):
    """One flow record binding and its cache policy."""

    record: str
    exporters: list[str]
    aging_mode: str
    max_entries: int
    active_seconds: int
    inactive_seconds: int
    update_seconds: int
    rate_limit: int


def _monitor(block: str) -> MonitorMap:
    fields: MonitorMap = {}
    for key, value in _fields(block):
        match key:
            case "RecordMapName":
                fields["record"] = value
            case "CacheAgingMode":
                fields["aging_mode"] = value
            case "CacheMaxEntries":
                fields["max_entries"] = int(value)
            case "CacheActiveTout":
                fields["active_seconds"] = int(value.split()[0])
            case "CacheInactiveTout":
                fields["inactive_seconds"] = int(value.split()[0])
            case "CacheUpdateTout":
                fields["update_seconds"] = int(value.split()[0])
            case "CacheRateLimit":
                fields["rate_limit"] = int(value)
    names = re.findall(
        r"(?m)^\s*ExportMapName:[ \t]*(\S+(?:\n[ \t]+[^\s:]+[ \t]*$)*)", block
    )
    if names:
        fields["exporters"] = " ".join(names).split()
    return fields


@register(OS.CISCO_IOSXR, "show flow monitor-map")
@register(OS.CISCO_IOSXR, r"show flow monitor-map (?P<map>\S+)")
class ShowFlowMonitorMapParser(
    BaseParser[dict[MonitorName, MonitorMap], "ShowFlowMonitorMapResultWithNulls"]
):
    """Read flow records, exporter bindings and cache settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> dict[MonitorName, MonitorMap]:
        """Read flow records, exporter bindings and cache settings."""
        result: dict[str, MonitorMap] = {}
        for block in re.split(r"(?m)(?=^Flow Monitor Map\s*:)", output):
            match = re.match(r"Flow Monitor Map\s*:\s*(\S+)", block)
            if match and (item := _monitor(block)):
                if match[1] in result:
                    raise ValueError("Duplicate monitor map")
                result[match[1]] = item
        if not result:
            raise ValueError("No monitor maps")
        return result
