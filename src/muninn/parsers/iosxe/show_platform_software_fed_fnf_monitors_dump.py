"""Parse IOS-XE FNF monitor definitions and records."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import HEX, report, values
from ._fields import add, labeled_fields, named_blocks
from ._qfp_fields import flag
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_monitors_dump import (
        ShowPlatformSoftwareFedFnfMonitorsDumpResultWithNulls,
    )

MonitorHandle = Annotated[str, SchemaDoc("FNF monitor handle.")]
FieldId = Annotated[str, SchemaDoc("Monitor field ID.")]
RecordNumber = Annotated[str, SchemaDoc("Monitor record number.")]


class Field(TypedDict, total=False):
    """Size, parameter, flags, and offset of one field."""

    field_id: str
    size: int
    param: str
    flags: str
    offset: int


class Monitor(TypedDict, total=False):
    """Monitor settings and field layout."""

    profile_id: str
    monitor_type: str
    monitor_type_name: str
    wdavc_remote_monitoring_remote_caching: str
    flags: str
    wireless_flags: str
    etta_or_base_profile: str
    fnf_mon_id: str
    exp_action: str
    exp_id: str
    cache_type: str
    wdavc_monitor_create_requested: bool | str
    is_wireless: bool | str
    assurance_mon: bool | str
    is_etta_over_fnf: bool | str
    swc_flag: bool | str
    ref_ct: int
    mon_field_cnt: int
    etta_refcnt: int
    active_timeout: int
    inactive_timeout: int
    cache_size: int
    record_size: int
    record_count: int
    fields: dict[FieldId, Field]
    records: dict[RecordNumber, Field]


class ShowPlatformSoftwareFedFnfMonitorsDumpResult(TypedDict):
    """Monitor details by handle."""

    monitors: dict[MonitorHandle, Monitor]


_FIELD = (
    r"field\((\d+)\) size\((?P<size>[^)]+)\) param\((?P<param>[^)]+)\) "
    r"flags\((?P<flags>[^)]+)\) offset\((?P<offset>[^)]+)\)"
)
_RECORD = (
    r"(\d+)\s*\|\s*(?P<field_id>[^|]*?)\s*\|\s*(?P<size>[^|]*?)\s*\|\s*"
    r"(?P<param>[^|]*?)\s*\|\s*(?P<flags>[^|]*?)\s*\|\s*(?P<offset>[^|]*)"
)
_SETTINGS = (
    r"profile_id\((?P<profile_id>\S+)\) ref_ct\((?P<ref_ct>\S+)\) "
    r"monitor_type\((?P<monitor_type>[^,]+), (?P<monitor_type_name>.+)\)",
    r"wdavc_monitor_create_requested\((?P<wdavc_monitor_create_requested>\S+)\)",
    r"wdavc_remote_monitoring_remote_caching\("
    r"(?P<wdavc_remote_monitoring_remote_caching>\S+)\)",
    r"flags\((?P<flags>\S+)\) is_wireless\((?P<is_wireless>\S+)\) "
    r"wireless_flags\((?P<wireless_flags>\S+)\)",
    r"assurance_mon\((?P<assurance_mon>\S+)\) mon_field_cnt\((?P<mon_field_cnt>\S+)\)"
    r"\s+is_etta_over_fnf (?P<is_etta_over_fnf>\S+) "
    r"ettaOrBaseProfile\((?P<etta_or_base_profile>\S+)\)",
    r"etta_refcnt\((?P<etta_refcnt>\S+)\) swc_flag (?P<swc_flag>\S+)",
    r"Active timeout \((?P<active_timeout>\S+)\) "
    r"Inactive timeout \((?P<inactive_timeout>\S+)\)",
)
_FLAGS = {
    "wdavc_monitor_create_requested",
    "is_wireless",
    "assurance_mon",
    "is_etta_over_fnf",
    "swc_flag",
}
_NUMBERS = {
    "ref_ct",
    "mon_field_cnt",
    "etta_refcnt",
    "active_timeout",
    "inactive_timeout",
}


def _definition(body: list[str]) -> Monitor:
    settings: dict[str, object] = {}
    fields: dict[str, Field] = {}
    for line in body:
        if field := re.fullmatch(_FIELD, line):
            add(fields, field[1], cast(Field, values(field, "size", "offset")), line)
            continue
        for pattern in _SETTINGS:
            if row := re.fullmatch(pattern, line):
                for name, value in values(row, *_NUMBERS).items():
                    add(
                        settings,
                        name,
                        flag(str(value)) if name in _FLAGS else value,
                        line,
                    )
                break
        else:
            raise ValueError(f"Invalid monitor setting: {line}")
    if fields:
        settings["fields"] = fields
    if not settings:
        raise ValueError("Missing monitor definition")
    return cast(Monitor, settings)


def _statistics(lines: Lines) -> Monitor:
    body = []
    while lines.rows and not lines.next_line.startswith(("Record ", "fnf_mon_hdl:")):
        body.append(lines.rows.popleft())
    numbers = {
        "active_timeout",
        "inactive_timeout",
        "cache_size",
        "record_size",
        "record_count",
    }
    labels = {
        name: name
        for name in numbers | {"fnf_mon_id", "exp_action", "exp_id", "cache_type"}
    }
    entry = labeled_fields(body, labels, numbers)
    if entry and lines.next_line.startswith("fnf_mon_hdl:"):
        return cast(Monitor, entry)
    lines.expect(r"Record \| Field \| Size \| Param \| Flags \| Offset")
    records: dict[str, Field] = {}
    while lines.rows and not lines.next_line.startswith("fnf_mon_hdl:"):
        row = lines.expect(_RECORD)
        add(records, row[1], cast(Field, values(row, "size", "offset")), row[0])
    entry["records"] = records
    return cast(Monitor, entry)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf monitors-dump",
    doc_template="show platform software fed switch <switch> fnf monitors-dump",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) fnf monitors-dump",
    doc_template="show platform software fed <mode> fnf monitors-dump",
)
class ShowPlatformSoftwareFedFnfMonitorsDumpParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfMonitorsDumpResult,
        "ShowPlatformSoftwareFedFnfMonitorsDumpResultWithNulls",
    ]
):
    """Parse FNF monitor definitions and records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfMonitorsDumpResult:
        """Read FNF monitor definitions and records."""
        lines = report(output)
        result = ShowPlatformSoftwareFedFnfMonitorsDumpResult(monitors={})
        if lines.next_line.startswith("FNF ") and "statistics" in lines.next_line:
            while lines.rows:
                lines.expect(r"FNF\s+monitor\s+statistics")
                entry = _statistics(lines)
                handle = lines.expect(r"fnf_mon_hdl:\s+(\d+)")
                add(result["monitors"], handle[1], entry, handle[0])
        else:
            lines.take("FNF Monitors")
            for handle, body in named_blocks(
                lines.rows, re.compile(rf"Monitor \(({HEX})\):")
            ).items():
                result["monitors"][handle] = _definition(body)
        return result
