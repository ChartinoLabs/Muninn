"""Parse IOS XR show running-config flow exporter-map."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_running_config_flow_exporter_map import (
        ShowRunningConfigFlowExporterMapResultWithNulls,
    )

ExporterName = Annotated[str, SchemaDoc("Flow exporter name.")]


class ExportConfig(TypedDict, total=False):
    """Configured collector and transport settings."""

    destination: str
    source_interface: str
    port: int
    dscp: int
    version: str
    data_timeout_seconds: int


@register(OS.CISCO_IOSXR, r"show running-config flow exporter-map")
class ShowRunningConfigFlowExporterMapParser(
    BaseParser[
        dict[ExporterName, ExportConfig],
        "ShowRunningConfigFlowExporterMapResultWithNulls",
    ]
):
    """Read configured exporter maps by name."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> dict[ExporterName, ExportConfig]:
        """Read configured exporter maps by name."""
        result: dict[str, ExportConfig] = {}
        for block in re.split(r"(?m)(?=^flow exporter-map )", output):
            header = re.match(r"flow exporter-map (\S+)", block)
            if not header:
                continue
            if header[1] in result:
                raise ValueError("Duplicate exporter map")
            item = _config(block)
            if item:
                result[header[1]] = item
        if not result:
            raise ValueError("No configured exporters")
        return result


def _config(block: str) -> ExportConfig:
    item: ExportConfig = {}
    for line in block.splitlines()[1:]:
        match line.split():
            case ["destination", address, *_]:
                item["destination"] = address
            case ["source", source]:
                item["source_interface"] = source
            case ["transport", "udp", port]:
                item["port"] = int(port)
            case ["dscp", dscp]:
                item["dscp"] = int(dscp)
            case ["version", version]:
                item["version"] = version
            case ["template", "data", "timeout", seconds]:
                item["data_timeout_seconds"] = int(seconds)
    return item
