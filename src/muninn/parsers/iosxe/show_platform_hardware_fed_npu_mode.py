"""Parse IOS-XE FED NPU loopback and PRBS diagnostic results."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ethernet_controller import Diagnostic, diagnostic
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH
from muninn.parsers.iosxe._fields import cli_lines, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_npu_mode import (
        ShowFedNpuModeResultWithNulls,
    )


class ShowFedNpuModeResult(TypedDict):
    """Command type, selected mode, and diagnostic result."""

    operation: str
    mode: NotRequired[int | str]
    diagnostic: Diagnostic


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"npu slot 1 port (?P<port_num>\d+) loopback (?P<num>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> npu slot 1 port "
        "<port-num> loopback <num>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"npu slot 1 port (?P<port_num>\d+) loopback (?P<num>\d+)",
    doc_template=(
        "show platform hardware fed <mode> npu slot 1 port <port-num> loopback <num>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"npu slot 1 port (?P<port_num>\d+) prbs_cmd (?P<num>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> npu slot 1 port "
        "<port-num> prbs_cmd <num>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"npu slot 1 port (?P<port_num>\d+) prbs_cmd (?P<num>\d+)",
    doc_template=(
        "show platform hardware fed <mode> npu slot 1 port <port-num> prbs_cmd <num>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"npu slot 1 port (?P<port_num>\d+) prbs_polynomial (?P<num>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> npu slot 1 port "
        "<port-num> prbs_polynomial <num>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"npu slot 1 port (?P<port_num>\d+) prbs_polynomial (?P<num>\d+)",
    doc_template=(
        "show platform hardware fed <mode> npu slot 1 port <port-num> "
        "prbs_polynomial <num>"
    ),
)
class ShowFedNpuModeParser(
    BaseParser[ShowFedNpuModeResult, "ShowFedNpuModeResultWithNulls"]
):
    """Parse FED NPU loopback and PRBS diagnostic results."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNpuModeResult:
        """Read NPU loopback and PRBS diagnostic results."""
        lines = Lines.from_rows(cli_lines(output))
        header = lines.expect(
            r"\*+ (LOOPBACK COMMAND|PRBS COMMAND|PRBS POLY) MODE\((.+)\)\*+"
        )
        footer = diagnostic(lines.expect(r"Port = .+")[0])
        lines.finish()
        result = ShowFedNpuModeResult(operation=header[1], diagnostic=footer)
        if not is_placeholder(header[2]):
            result["mode"] = int(header[2]) if header[2].isdecimal() else header[2]
        return result
