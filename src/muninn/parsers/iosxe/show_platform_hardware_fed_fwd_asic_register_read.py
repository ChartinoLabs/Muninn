"""Parse IOS-XE FED ASIC register fields."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH, hex_fields
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_register_read import (
        ShowFedAsicRegisterReadResultWithNulls,
    )


Field = Annotated[str, SchemaDoc("Register field name.")]


class ShowFedAsicRegisterReadResult(TypedDict):
    """Register location and its hexadecimal fields."""

    asic: int
    core: int
    module: int
    register_name: str
    indices: list[int]
    fields: dict[Field, str]


@register(
    OS.CISCO_IOSXE,
    SWITCH
    + (
        r"fwd-asic register read register-name (?P<reg_name>[^\s|]+) asic "
        r"(?P<asic>\d+) core (?P<core>\d+)"
    ),
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic register read "
        "register-name <reg-name> asic <asic> core <core>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE
    + (
        r"fwd-asic register read register-name (?P<reg_name>[^\s|]+) asic "
        r"(?P<asic>\d+) core (?P<core>\d+)"
    ),
    doc_template=(
        "show platform hardware fed <mode> fwd-asic register read "
        "register-name <reg-name> asic <asic> core <core>"
    ),
)
class ShowFedAsicRegisterReadParser(
    BaseParser[ShowFedAsicRegisterReadResult, "ShowFedAsicRegisterReadResultWithNulls"]
):
    """Parse FED ASIC register fields."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicRegisterReadResult:
        """Read ASIC register fields."""
        lines = Lines.from_rows(cli_lines(output))
        location = lines.expect(r"For asic (\d+) core (\d+)")
        module = lines.expect(r"Module (\d+) - ([^\s\[]+)\[(\d+)\]\[(\d+)\]")
        fields = hex_fields(list(lines.rows), r"(\S+)\s*:")
        return ShowFedAsicRegisterReadResult(
            asic=int(location[1]),
            core=int(location[2]),
            module=int(module[1]),
            register_name=module[2],
            indices=[int(module[3]), int(module[4])],
            fields=fields,
        )
