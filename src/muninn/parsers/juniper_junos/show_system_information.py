"""Parse Junos 'show system information' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import labeled_fields
from muninn.parsers.juniper_junos._output import output_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_system_information import (
        ShowSystemInformationResultWithNulls,
    )


class ShowSystemInformationResult(TypedDict):
    """Hardware, OS family, release, and hostname."""

    model: NotRequired[str]
    family: NotRequired[str]
    junos_version: NotRequired[str]
    hostname: NotRequired[str]


@register(OS.JUNIPER_JUNOS, "show system information")
class ShowSystemInformationParser(
    BaseParser[ShowSystemInformationResult, "ShowSystemInformationResultWithNulls"]
):
    """Parse Junos system information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemInformationResult:
        """Use the same release and host fields as show version."""
        labels = {"Model", "Family", "Junos", "Hostname"}
        fields = labeled_fields(output_lines(output, cls.command), labels)
        if not fields:
            raise ValueError("Missing system information")
        return cast(
            ShowSystemInformationResult,
            {
                "junos_version" if k == "Junos" else k.lower(): v
                for k, v in fields.items()
            },
        )
