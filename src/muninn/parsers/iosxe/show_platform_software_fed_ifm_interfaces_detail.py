"""Parse IOS-XE FED interface counts by type and state."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import entry, table
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ifm_interfaces_detail import (
        ShowPlatformSoftwareFedIfmInterfacesDetailResultWithNulls,
    )

InterfaceType = Annotated[str, SchemaDoc("IFM interface type.")]


class StateCounts(TypedDict, total=False):
    """Counts in the states printed by IFM."""

    initializing: int
    init_failed: int
    init_done: int
    ready: int
    pending_delete: int
    delete: int


class ShowPlatformSoftwareFedIfmInterfacesDetailResult(TypedDict):
    """Interface state counts per type."""

    interface_types: dict[InterfaceType, StateCounts]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm interfaces detail",
    doc_template="show platform software fed switch <switch> ifm interfaces detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm interfaces detail",
    doc_template="show platform software fed <mode> ifm interfaces detail",
)
class ShowPlatformSoftwareFedIfmInterfacesDetailParser(
    BaseParser[
        ShowPlatformSoftwareFedIfmInterfacesDetailResult,
        "ShowPlatformSoftwareFedIfmInterfacesDetailResultWithNulls",
    ]
):
    """Read FED interface counts by type and state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedIfmInterfacesDetailResult:
        """Parse interface counts by type and state."""
        _, rows = table(
            output,
            "type_n_state intializing init_failed init_done ready "
            "pending_delete delete",
        )
        counts: dict[str, StateCounts] = {}
        keys = "initializing init_failed init_done ready pending_delete delete"
        for line, values in rows:
            add(counts, values[0], entry(StateCounts, keys, values[1:], line), line)
        return {"interface_types": counts}
