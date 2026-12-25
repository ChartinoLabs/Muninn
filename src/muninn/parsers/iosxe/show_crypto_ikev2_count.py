"""Parse IOS-XE 'show crypto ikev2 count' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_count import (
        ShowCryptoIkev2CountResultWithNulls,
    )


class ShowCryptoIkev2CountResult(TypedDict, total=False):
    """Session and security association counts."""

    negotiating_sas: int
    sessions: int
    active_sas: int
    created_sas: int
    deleted_sas: int
    marked_for_deletion_sas: int


@register(OS.CISCO_IOSXE, "show crypto ikev2 count")
class ShowCryptoIkev2CountParser(
    BaseParser[ShowCryptoIkev2CountResult, "ShowCryptoIkev2CountResultWithNulls"]
):
    """Parse IKEv2 session and SA counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2CountResult:
        """Read each printed count, including zeros."""
        lines = Lines(command_body(output, cls.command))
        counts = {}
        for label, field in (
            ("Negotiating SAs", "negotiating_sas"),
            ("Session", "sessions"),
            ("Active SAs", "active_sas"),
            ("Created SAs", "created_sas"),
            ("Deleted SAs", "deleted_sas"),
            ("Marked for Deletion SAs", "marked_for_deletion_sas"),
        ):
            if (value := lines.number(rf"(.+?)\s+{label}")) is not None:
                counts[field] = value
        lines.finish()
        if not counts:
            raise ValueError("No IKEv2 counts")
        return cast(ShowCryptoIkev2CountResult, counts)
