"""Parse IOS-XE forwarding manager access list messaging statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_fields, counter_value
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_access_list_statistics import (
        ShowPlatformSoftwareAccessListStatisticsResultWithNulls,
    )


Operation = Annotated[str, SchemaDoc("QFP operation, such as Match Add or Bind.")]


class FamilyCounters(TypedDict, total=False):
    """Entry deletion and list deletion have separate counters."""

    entry_add: int
    entry_delete: int
    bind: int
    unbind: int
    resequence: int
    delete: int


class QfpCounters(TypedDict, total=False):
    """QFP requests and acknowledgments."""

    count: int
    replace: int
    ack_success: int
    ack_error: int


class ShowPlatformSoftwareAccessListStatisticsResult(TypedDict, total=False):
    """Messaging statistics and synchronization counters."""

    set_log_threshold: int
    interval: int
    address_families: dict[AddressFamily, FamilyCounters]
    sync_start: int
    sync_end: int
    qfp: dict[Operation, QfpCounters]


_GLOBAL = {
    "Set Log Threshold": "set_log_threshold",
    "Interval": "interval",
    "Access-list Sync Start": "sync_start",
    "End": "sync_end",
}
_FAMILY = {
    "Entry Add": "entry_add",
    "Bind": "bind",
    "Unbind": "unbind",
    "Resequence": "resequence",
    "Delete": "delete",
}


def _qfp(line: str, operation: str) -> QfpCounters:
    labels = {
        f"QFP {operation}": "count",
        "Replace": "replace",
        "ACK Success": "ack_success",
        "ACK Error": "ack_error",
    }
    return cast(QfpCounters, counter_fields([line], labels))


def _family(family: str, rows: list[str]) -> FamilyCounters:
    fields: dict[str, int] = {}
    seen: set[str] = set()
    prefix = f"{family} Access-list "
    labels = {prefix + label: key for label, key in _FAMILY.items()}
    for line in rows:
        # Delete refers to an entry on the Add line and the whole list elsewhere.
        delete = (
            "entry_delete"
            if line.partition(":")[0].rstrip() == prefix + "Entry Add"
            else "delete"
        )
        keys = {**labels, "Delete": delete, "Unbind": "unbind"}
        for item in line.split(","):
            label, sep, value = item.partition(":")
            key = keys.get(label.strip())
            if not sep or not key or key in seen:
                raise ValueError(f"Invalid or duplicate access list counter: {line}")
            seen.add(key)
            count = counter_value(value.strip(), line)
            if count is not None:
                fields[key] = count
    return cast(FamilyCounters, fields)


@register(OS.CISCO_IOSXE, "show platform software access-list fp active statistics")
@register(OS.CISCO_IOSXE, "show platform software access-list rp active statistics")
class ShowPlatformSoftwareAccessListStatisticsParser(
    BaseParser[
        ShowPlatformSoftwareAccessListStatisticsResult,
        "ShowPlatformSoftwareAccessListStatisticsResultWithNulls",
    ]
):
    """Read forwarding manager access list messaging statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareAccessListStatisticsResult:
        """Parse forwarding manager access list messaging statistics."""
        lines = Lines(
            output, "show platform software access-list (?:rp|fp) active statistics"
        )
        lines.expect("Forwarding Manager Access-list Messaging Statistics")
        global_rows: list[str] = []
        families: dict[str, list[str]] = {}
        qfp: dict[str, QfpCounters] = {}
        for line in lines.rows:
            if match := re.fullmatch(r"QFP ([^:]+?):\s*.+", line):
                add(qfp, match[1], _qfp(line, match[1]), line)
            elif match := re.fullmatch(r"(\S+) Access-list (.+)", line):
                families.setdefault(match[1], []).append(line)
            else:
                global_rows.append(line)
        result = cast(
            ShowPlatformSoftwareAccessListStatisticsResult,
            counter_fields(global_rows, _GLOBAL) if global_rows else {},
        )
        if families:
            result["address_families"] = {
                name: _family(name, rows) for name, rows in families.items()
            }
        if qfp:
            result["qfp"] = qfp
        if not result:
            raise ValueError("Missing access list statistics")
        return result
