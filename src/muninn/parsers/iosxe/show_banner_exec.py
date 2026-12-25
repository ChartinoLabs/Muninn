"""Parse IOS-XE EXEC and message-of-the-day banners."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_banner_exec import ShowBannerExecResultWithNulls


class ShowBannerExecResult(TypedDict):
    """The banner as displayed, including internal line breaks."""

    banner: str


@register(OS.CISCO_IOSXE, "show banner motd")
@register(OS.CISCO_IOSXE, "show banner exec")
class ShowBannerExecParser(
    BaseParser[ShowBannerExecResult, "ShowBannerExecResultWithNulls"]
):
    """Parse the banner without interpreting its contents as CLI fields."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowBannerExecResult:
        """Normalize transport line endings and remove framing newlines."""
        return {"banner": "\n".join(output.strip("\r\n").splitlines())}
