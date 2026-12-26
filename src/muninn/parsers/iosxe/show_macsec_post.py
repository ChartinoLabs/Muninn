"""Parse IOS-XE show macsec post output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_macsec_post import ShowMacsecPostResultWithNulls


class ShowMacsecPostResult(TypedDict):
    """Capable interfaces and any reported POST results."""

    macsec_capable: list[str]
    post_results: NotRequired[dict[InterfaceName, str]]


@register(OS.CISCO_IOSXE, "show macsec post")
class ShowMacsecPostParser(
    BaseParser[ShowMacsecPostResult, "ShowMacsecPostResultWithNulls"]
):
    """Parse show macsec post."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MACSEC})

    @classmethod
    def parse(cls, output: str) -> ShowMacsecPostResult:
        """Read show macsec post output."""
        lines = Lines(command_body(output, "show macsec post"))
        lines.expect(r"MACsec Capable Interface\s+POST Result")
        lines.expect("-+")
        result = ShowMacsecPostResult(macsec_capable=[])
        seen = set()
        while lines.rows:
            row = lines.expect(rf"({INTERFACE_NAME})(?:\s+(.+))?")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            if name in seen:
                raise ValueError(f"Duplicate interface: {row[0]}")
            seen.add(name)
            result["macsec_capable"].append(name)
            if has_value(row[2]):
                result.setdefault("post_results", {})[name] = row[2]
        if not seen:
            raise ValueError("Missing MACsec POST rows")
        return result
