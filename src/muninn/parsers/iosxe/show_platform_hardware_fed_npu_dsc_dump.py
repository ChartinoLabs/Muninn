"""Parse IOS-XE FED NPU DSC diagnostics."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import SWITCH
from muninn.parsers.iosxe._fed_asic_npu import DscDump, read_dsc_dump
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_npu_dsc_dump import (
        ShowFedNpuDscDumpResultWithNulls,
    )


class ShowFedNpuDscDumpResult(DscDump):
    """NPU diagnostic request, DSC objects, and command result."""


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"npu slot 1 port (?P<port_num>\d+) dsc_dump",
    doc_template=(
        "show platform hardware fed switch <switch> npu slot 1 port <port-num> dsc_dump"
    ),
)
class ShowFedNpuDscDumpParser(
    BaseParser[ShowFedNpuDscDumpResult, "ShowFedNpuDscDumpResultWithNulls"]
):
    """Parse FED NPU DSC diagnostics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNpuDscDumpResult:
        """Read NPU DSC diagnostics."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect(r"\*+ DSC DUMP \*+")
        return read_dsc_dump(lines, fed=True)
