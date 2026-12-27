"""Parse 'system identity print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._print_rows import labeled_entry

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.system_identity_print import (
        SystemIdentityPrintResultWithNulls,
    )


class SystemIdentityPrintResult(TypedDict):
    """Configured system name."""

    name: str


@register(OS.MIKROTIK_ROUTEROS, "system identity print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "system identity print")
class SystemIdentityPrintParser(
    BaseParser[SystemIdentityPrintResult, "SystemIdentityPrintResultWithNulls"]
):
    """Read the system identity."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> SystemIdentityPrintResult:
        """Parse 'system identity print' output."""
        return labeled_entry(output, SystemIdentityPrintResult)
