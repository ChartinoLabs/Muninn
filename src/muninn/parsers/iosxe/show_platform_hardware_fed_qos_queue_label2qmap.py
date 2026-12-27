"""Parse IOS-XE FED QoS queue label2qmap output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_qos import numbers, report
from muninn.parsers.iosxe._fields import CELL, add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_qos_queue_label2qmap import (
        ShowPlatformHardwareFedQosQueueLabel2QmapResultWithNulls,
    )


Label = Annotated[str, SchemaDoc("Egress DATA queue label.")]


class MappingEntry(TypedDict, total=False):
    """Queue, threshold and virtual queue selected by the label."""

    queue: int
    threshold: int
    vq: int


class ShowPlatformHardwareFedQosQueueLabel2QmapResult(TypedDict):
    """Label mappings for one ASIC, core and port."""

    asic: str
    core: str
    port: str
    labels: dict[Label, MappingEntry]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue"
    r" label2qmap qmap-egress-data interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed <mode> qos queue label2qmap"
        " qmap-egress-data interface <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" label2qmap qmap-egress-data interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue label2qmap"
        " qmap-egress-data interface <interface>"
    ),
)
class ShowPlatformHardwareFedQosQueueLabel2QmapParser(
    BaseParser[
        ShowPlatformHardwareFedQosQueueLabel2QmapResult,
        "ShowPlatformHardwareFedQosQueueLabel2QmapResultWithNulls",
    ]
):
    """Parse FED QoS queue label2qmap output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedQosQueueLabel2QmapResult:
        """Read the reported QoS queue label2qmap data."""
        lines = report(output)
        h = lines.expect(
            r"Egress DATA Queue Mapping - Asic/Core/Port: (\d+)/(\d+)/(\d+)"
        )
        lines.expect(r"Label Q Threshold VQ( \| Label Q Threshold VQ){2}")
        labels: dict[str, MappingEntry] = {}
        for row in lines.rows:
            cells = re.findall(CELL, row)
            if len(cells) not in (4, 12):
                raise ValueError(f"Invalid label mapping: {row}")
            for i in range(0, len(cells), 4):
                if not cells[i].isdecimal():
                    raise ValueError(f"Invalid label: {row}")
                entry = numbers(row, "queue threshold vq", cells[i + 1 : i + 4])
                add(labels, cells[i], cast(MappingEntry, entry), row)
        if not labels:
            raise ValueError("No label mappings")
        return {"asic": h[1], "core": h[2], "port": h[3], "labels": labels}
