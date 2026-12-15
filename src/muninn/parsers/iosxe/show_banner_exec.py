"""Parse IOS-XE EXEC banner text."""

from typing import ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class ShowBannerExecResult(TypedDict):
    """The banner as displayed, including internal line breaks."""

    banner: str


@register(OS.CISCO_IOSXE, "show banner exec")
class ShowBannerExecParser(BaseParser[ShowBannerExecResult]):
    """Parse the banner without interpreting its contents as CLI fields."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowBannerExecResult:
        """Normalize transport line endings and remove framing newlines."""
        return {"banner": "\n".join(output.strip("\r\n").splitlines())}
