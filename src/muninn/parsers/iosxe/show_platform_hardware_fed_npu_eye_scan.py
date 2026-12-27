"""Parse IOS-XE FED NPU eye scan measurements."""

from typing import TYPE_CHECKING, ClassVar, NotRequired

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ethernet_controller import Diagnostic, diagnostic
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH
from muninn.parsers.iosxe._fed_asic_npu import (
    EyeCapture,
    Request,
    read_eye_capture,
    request,
)
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_npu_eye_scan import (
        ShowFedNpuEyeScanResultWithNulls,
    )


class ShowFedNpuEyeScanResult(Request):
    """Eye capture with NPU request and command result."""

    eye_capture: EyeCapture
    diagnostic: NotRequired[Diagnostic]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"npu slot 1 port (?P<port_num>\d+) eye_scan",
    doc_template=(
        "show platform hardware fed switch <switch> npu slot 1 port <port-num> eye_scan"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"npu slot 1 port (?P<port_num>\d+) eye_scan",
    doc_template=(
        "show platform hardware fed <mode> npu slot 1 port <port-num> eye_scan"
    ),
)
class ShowFedNpuEyeScanParser(
    BaseParser[ShowFedNpuEyeScanResult, "ShowFedNpuEyeScanResultWithNulls"]
):
    """Parse FED NPU eye scan measurements."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNpuEyeScanResult:
        """Read NPU eye scan measurements."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect(r"\*+ EYE SCAN \*+")
        coordinates = request(lines)
        if not lines.rows:
            raise ValueError("Missing eye scan")
        footer = lines.rows.pop() if lines.rows[-1].startswith("Port =") else None
        result = ShowFedNpuEyeScanResult(
            **coordinates, eye_capture=read_eye_capture(lines)
        )
        if footer:
            result["diagnostic"] = diagnostic(footer)
        return result
