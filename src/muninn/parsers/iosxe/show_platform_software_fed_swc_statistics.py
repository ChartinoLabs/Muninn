"""Parse IOS-XE SWC statistics."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast, get_type_hints

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_punt import report
from ._fields import add, counter_value, is_placeholder, named_blocks

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_swc_statistics import (
        ShowPlatformSoftwareFedSwcStatisticsResultWithNulls,
    )


class Upload(TypedDict, total=False):
    """File upload activity."""

    last_file_uploaded: str
    time_of_upload: str
    current_file_uploading: str
    files_queued_for_upload: list[str]
    number_of_files_queued: int
    last_failed_upload: str
    files_failed_to_upload: int
    files_successfully_uploaded: int


class Creation(TypedDict, total=False):
    """File creation details."""

    last_file_created: str
    time_of_creation: str


class Flows(TypedDict, total=False):
    """SWC file flow counters."""

    number_of_flows_in_prev_file: int
    number_of_flows_in_curr_file: int
    invalid_dropped_flows: int
    error_dropped_flows: int


class Flags(TypedDict, total=False):
    """Registration and debug settings."""

    is_registered: str
    delete_debug: str
    exporter_delete_debug: str
    certificate_validation: str


class ShowPlatformSoftwareFedSwcStatisticsResult(TypedDict, total=False):
    """SWC file, flow, and registration sections."""

    upload: Upload
    file_creation: Creation
    flows: Flows
    flags: Flags


def _section(body: list[str], schema: type) -> dict[str, object]:
    kinds = get_type_hints(schema)
    fields: dict[str, object] = {}
    for line in body:
        row = re.fullmatch(r"\d+:\s+(.+?)\s*:\s*(.*)", line)
        if not row:
            raise ValueError(f"Invalid SWC row: {line}")
        key = "_".join(row[1].lower().split())
        if key not in kinds:
            raise ValueError(f"Unknown SWC statistic: {line}")
        value = row[2]
        if is_placeholder(value):
            continue
        if key == "files_queued_for_upload":
            add(fields, key, re.split(r",\s*", value), line)
        elif kinds[key] is int:
            add(fields, key, counter_value(value, line), line)
        else:
            add(fields, key, value, line)
    return fields


_SECTIONS = {
    "Upload Statistics": ("upload", Upload),
    "File Creation Statistics": ("file_creation", Creation),
    "Flow Statistics": ("flows", Flows),
    "Flags": ("flags", Flags),
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) swc statistics",
    doc_template="show platform software fed switch <switch> swc statistics",
)
class ShowPlatformSoftwareFedSwcStatisticsParser(
    BaseParser[
        ShowPlatformSoftwareFedSwcStatisticsResult,
        "ShowPlatformSoftwareFedSwcStatisticsResultWithNulls",
    ]
):
    """Parse SWC statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSwcStatisticsResult:
        """Read SWC statistics."""
        sections = named_blocks(report(output).rows, re.compile(r"SWC (.+):"))
        result: dict[str, object] = {}
        for title, body in sections.items():
            if title not in _SECTIONS or not body:
                raise ValueError(f"Unexpected SWC section: SWC {title}:")
            name, schema = _SECTIONS[title]
            result[name] = _section(body, schema)
        return cast(ShowPlatformSoftwareFedSwcStatisticsResult, result)
