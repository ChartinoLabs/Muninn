"""Parse IOS and IOS-XE show cts credentials output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_credentials import (
        ShowCtsCredentialsResultWithNulls,
    )


class ShowCtsCredentialsResult(TypedDict):
    """CTS password status and associated identity."""

    password_status: str
    device_id: NotRequired[str]


@register(OS.CISCO_IOS, "show cts credentials")
@register(OS.CISCO_IOSXE, "show cts credentials")
class ShowCtsCredentialsParser(
    BaseParser[ShowCtsCredentialsResult, "ShowCtsCredentialsResultWithNulls"]
):
    """Parse show cts credentials."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsCredentialsResult:
        """Read the credential status after any IOS show-tech preamble."""
        lines = Lines.cts(output, "show cts credentials")
        if lines.take(r"Load for five secs: .+"):
            lines.expect(r"Time source is .+")
            lines.expect(r"-+ show cts credentials\s+-+")
        row = lines.expect(r"CTS password is ([^,]+)(?:, device-id = (.+))?")
        lines.finish()
        result = ShowCtsCredentialsResult(password_status=row[1])
        if row[2] and has_value(row[2]):
            result["device_id"] = row[2]
        return result
