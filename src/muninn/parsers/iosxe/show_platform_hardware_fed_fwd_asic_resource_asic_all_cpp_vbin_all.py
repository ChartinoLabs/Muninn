"""Parse IOS-XE FED CPP virtual bins."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import SWITCH, Asic, hex_fields
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    cli_lines,
    named_blocks,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_resource_asic_all_cpp_vbin_all import (  # noqa: E501
        ShowFedAsicCppVbinResultWithNulls,
    )


BinIndex = Annotated[str, SchemaDoc("CPP_VBIN index as printed.")]
BinField = Annotated[str, SchemaDoc("Virtual bin field name.")]


class ShowFedAsicCppVbinResult(TypedDict):
    """Virtual bin assignments by ASIC and CPP_VBIN index."""

    asics: dict[Asic, dict[BinIndex, dict[BinField, str]]]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource asic all cpp-vbin all",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource asic "
        "all cpp-vbin all"
    ),
)
class ShowFedAsicCppVbinParser(
    BaseParser[ShowFedAsicCppVbinResult, "ShowFedAsicCppVbinResultWithNulls"]
):
    """Parse FED CPP virtual bins."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicCppVbinResult:
        """Read CPP virtual bins."""
        asics: dict[str, dict[str, dict[str, str]]] = {}
        for header, body in blocks(cli_lines(output), r"ASIC#(\d+):"):
            # The ASIC heading repeats when the CLI continues at bin 0x11.
            bins = asics.setdefault(header[1], {})
            groups = named_blocks(
                body,
                re.compile(r"CPP Virtual Bin \(CPP_VBIN\) \[(0x[\da-fA-F]+|\d+)\]"),
            )
            for index, values in groups.items():
                fields = hex_fields(values, r"(virtualBin\d+)\s*=")
                add(bins, index, fields, f"{header[0]} CPP_VBIN {index}")
        if not asics:
            raise ValueError("Missing CPP virtual bins")
        return {"asics": asics}
