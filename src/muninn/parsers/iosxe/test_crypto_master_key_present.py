"""IOS-XE master key presence test."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.test_crypto_master_key_present import (
        MasterKeyPresentResultWithNulls,
    )


class MasterKeyPresentResult(TypedDict):
    """Numeric presence flag printed by the master key test."""

    master_key_present: int


@register(OS.CISCO_IOSXE, "test crypto master-key present")
class TestCryptoMasterKeyPresentParser(
    BaseParser[MasterKeyPresentResult, "MasterKeyPresentResultWithNulls"]
):
    """Parse the master key test result."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> MasterKeyPresentResult:
        """Read the single labeled flag."""
        lines = Lines(output, cls.command)
        row = lines.expect(r"test master key:\s*Master key present:\s*(\d+)")
        lines.finish()
        return {"master_key_present": int(row[1])}
