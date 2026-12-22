"""Parse IOS-XE show monitor capture output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CpuLoad, cpu_load, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_monitor_capture import (
        ShowMonitorCaptureResultWithNulls,
    )


CaptureName = Annotated[str, SchemaDoc("Packet capture name.")]


class Capture(TypedDict):
    """Capture target, filter, storage and limits."""

    interface: NotRequired[str]
    direction: NotRequired[str]
    status: NotRequired[str]
    filter: NotRequired[str]
    source_ip: NotRequired[str]
    destination_ip: NotRequired[str]
    protocol: NotRequired[str]
    buffer_type: NotRequired[str]
    buffer_size_mb: NotRequired[int]
    file_name: NotRequired[str]
    total_file_size_mb: NotRequired[int]
    files_in_ring: NotRequired[int]
    packet_limit: NotRequired[int]
    duration_seconds: NotRequired[int]
    packet_size_bytes: NotRequired[int]
    packets_per_second: NotRequired[int]
    sampling_rate: NotRequired[int]


class ShowMonitorCaptureResult(TypedDict):
    """Capture sessions by name."""

    captures: dict[CaptureName, Capture]
    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]


_LABELS = {
    "Interface": "interface",
    "Direction": "direction",
    "Status": "status",
    "Source IP": "source_ip",
    "Destination IP": "destination_ip",
    "Protocol": "protocol",
    "Buffer Type": "buffer_type",
    "Buffer Size (in MB)": "buffer_size_mb",
    "Associated file name": "file_name",
    "Total size of files(in MB)": "total_file_size_mb",
    "Number of files in ring": "files_in_ring",
    "Size of buffer(in MB)": "buffer_size_mb",
    "Number of Packets to capture": "packet_limit",
    "Packet Capture duration": "duration_seconds",
    "Packet Size to capture": "packet_size_bytes",
    "Maximum number of packets to capture per second": "packets_per_second",
    "Packets per second": "packets_per_second",
    "Packet sampling rate": "sampling_rate",
}


def _capture(lines: list[str]) -> Capture:
    labels = []
    for raw in lines:
        line = raw.strip().removesuffix(" (no limit)").removesuffix(" (no sampling)")
        if line.startswith("Interface:") and "," in line:
            interface, direction = line.split(",", 1)
            if not re.fullmatch(r"\s*Direction\s*:\s*[^,]*", direction):
                raise ValueError(f"Invalid capture target: {line}")
            labels.extend((interface, direction))
        else:
            labels.append(line)
    fields = read_fields(
        labels,
        _LABELS,
        {
            "buffer_size_mb",
            "total_file_size_mb",
            "files_in_ring",
            "packet_limit",
            "duration_seconds",
            "packet_size_bytes",
            "packets_per_second",
            "sampling_rate",
        },
    )
    if "interface" in fields:
        fields["interface"] = canonical_interface_name(
            str(fields["interface"]), os=OS.CISCO_IOSXE
        )
    filter_indent = None
    for raw in lines:
        line = raw.strip()
        if line == "Filter Details:":
            filter_indent = len(raw) - len(raw.lstrip())
        elif (
            filter_indent is not None
            and len(raw) - len(raw.lstrip()) > filter_indent
            and line
            and ":" not in line
        ):
            filter_indent = None
            fields["filter"] = line
    if not fields:
        raise ValueError("Incomplete capture")
    return cast(Capture, fields)


@register(OS.CISCO_IOSXE, r"show monitor capture (?P<name>\S+)")
@register(OS.CISCO_IOSXE, "show monitor capture")
class ShowMonitorCaptureParser(
    BaseParser[ShowMonitorCaptureResult, "ShowMonitorCaptureResultWithNulls"]
):
    """Parse monitor capture data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMonitorCaptureResult:
        """Extract the reported values."""
        result = ShowMonitorCaptureResult(captures={})
        header, *blocks = re.split(
            r"(?m)^[ \t]*Status Information for Capture ", output
        )
        for raw in header.splitlines():
            line = raw.strip()
            if line.startswith("Load for "):
                if load := cpu_load(line.removeprefix("Load for ")):
                    result["load"] = load
            elif line.startswith("Time source is "):
                result["time_source"] = line.removeprefix("Time source is ")
        for block in blocks:
            name, *lines = block.splitlines()
            name = name.strip()
            if not name or name in result["captures"]:
                raise ValueError(f"Invalid capture name: {name}")
            result["captures"][name] = _capture(lines)
        if not result["captures"]:
            raise ValueError("No captures")
        return result
