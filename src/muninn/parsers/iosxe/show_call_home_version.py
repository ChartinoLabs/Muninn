"""Parse IOS-XE show call-home version output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_home_version import (
        ShowCallHomeVersionResultWithNulls,
    )


ComponentName = Annotated[str, SchemaDoc("Call Home component name.")]


class ShowCallHomeVersionResult(TypedDict):
    """Call Home release and reported component versions."""

    version: str
    components: NotRequired[list[str]]
    component_versions: NotRequired[dict[ComponentName, str]]


@register(OS.CISCO_IOSXE, "show call-home version")
class ShowCallHomeVersionParser(
    BaseParser[ShowCallHomeVersionResult, "ShowCallHomeVersionResultWithNulls"]
):
    """Parse show call-home version on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCallHomeVersionResult:
        """Read show call-home version output."""
        lines = Lines(output, "show call-home version")
        result = ShowCallHomeVersionResult(
            version=lines.expect(r"Call-Home Version (\S+)")[1]
        )
        if lines.take("Component Version:"):
            seen: set[str] = set()
            result["components"] = []
            while lines.rows:
                row = lines.expect(r"(\S+):\s*(.+)")
                if row[1] in seen:
                    raise ValueError(f"Duplicate component: {row[0]}")
                seen.add(row[1])
                # A component can be listed even when its version is unknown.
                result["components"].append(row[1])
                if not is_placeholder(row[2]):
                    result.setdefault("component_versions", {})[row[1]] = row[2]
        lines.finish()
        return result
