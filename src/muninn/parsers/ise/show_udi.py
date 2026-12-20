"""Parse the ISE unique device identifier."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_udi import ShowUdiResultWithNulls


class ShowUdiResult(TypedDict):
    """Device identifiers using inventory field names."""

    pid: str
    vid: str
    serial_number: str


@register(OS.CISCO_ISE, "show udi")
class ShowUdiParser(BaseParser[ShowUdiResult, "ShowUdiResultWithNulls"]):
    """Read the appliance product, revision and serial number."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    @classmethod
    def parse(cls, output: str) -> ShowUdiResult:
        """Map the SPID and VPID labels to PID and VID."""
        fields = {}
        for line in output.splitlines():
            key, _, value = line.partition(":")
            if value.strip():
                fields[key.strip()] = value.strip()
        return ShowUdiResult(
            pid=fields["SPID"], vid=fields["VPID"], serial_number=fields["Serial"]
        )
