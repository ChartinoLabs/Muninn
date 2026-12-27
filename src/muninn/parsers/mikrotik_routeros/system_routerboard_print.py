"""Parse 'system routerboard print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._print_rows import labeled_entry

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.system_routerboard_print import (
        SystemRouterboardPrintResultWithNulls,
    )


class SystemRouterboardPrintResult(TypedDict):
    """Board identity, firmware, and any upgrade comment."""

    comment: NotRequired[str]
    routerboard: bool
    board_name: NotRequired[str]
    model: NotRequired[str]
    revision: NotRequired[str]
    serial_number: NotRequired[str]
    firmware_type: NotRequired[str]
    factory_firmware: NotRequired[str]
    current_firmware: NotRequired[str]
    upgrade_firmware: NotRequired[str]


@register(OS.MIKROTIK_ROUTEROS, "system routerboard print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "system routerboard print")
class SystemRouterboardPrintParser(
    BaseParser[SystemRouterboardPrintResult, "SystemRouterboardPrintResultWithNulls"]
):
    """Read RouterBOARD identification and firmware versions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> SystemRouterboardPrintResult:
        """Parse 'system routerboard print' output."""
        return labeled_entry(output, SystemRouterboardPrintResult)
