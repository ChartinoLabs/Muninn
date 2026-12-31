"""Parse Alcatel-Lucent AOS 'show interfaces port' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    cells,
    insert,
    lines,
    port,
    table,
)
from muninn.parsers.alcatel_aos._port_alias import (
    HEADING,
    PortAlias,
    alias_row,
    alias_rows,
    alias_values,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_interfaces_port import (
        ShowInterfacesPortResultWithNulls,
    )


class PortStatus(PortAlias, total=False):
    """Interface status with optional shutdown and recovery information."""

    violations: str
    recovery_time: int
    recovery_max: int
    permanent_shutdown: bool
    wait_to_restore: bool


class ShowInterfacesPortResult(TypedDict):
    """Port status and recovery settings by interface."""

    interfaces: dict[InterfaceName, PortStatus]


_RECOVERY = (
    "Legends: WTR - Wait To Restore # - WTR Timer is Running & Port is in "
    "wait-to-restore state * - Permanent Shutdown "
    "Slot/ Admin Link Violations Recovery Recovery WTR Alias "
    "Port Status Status Time Max (sec)"
)


def _recovery_row(row: str, cuts: list[int]) -> tuple[str, PortStatus]:
    name, *values, wtr, alias = alias_values(row, cuts)
    fields = cells(
        row,
        (
            "admin_status",
            "link_status",
            "violations",
            "recovery_time",
            "recovery_max",
            "wtr_seconds",
            "alias",
        ),
        [*values, wtr.removeprefix("#"), alias],
        numbers=("recovery_time", "recovery_max", "wtr_seconds"),
    )
    entry = cast(PortStatus, fields)
    if name.startswith("*"):
        entry["permanent_shutdown"] = True
    if wtr.startswith("#"):
        entry["wait_to_restore"] = True
    return port(name.removeprefix("*"), row), entry


@register(OS.ALCATEL_AOS, "show interfaces port")
class ShowInterfacesPortParser(
    BaseParser[ShowInterfacesPortResult, "ShowInterfacesPortResultWithNulls"]
):
    """Parse 'show interfaces port'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesPortResult:
        """Parse the output of 'show interfaces port'."""
        heading, cuts, rows = table(
            lines(output, cls.command, aligned=True), HEADING, _RECOVERY
        )
        result = ShowInterfacesPortResult(interfaces={})
        for row in alias_rows(rows):
            if heading == _RECOVERY:
                name, entry = _recovery_row(row, cuts)
            else:
                name, alias = alias_row(row, cuts)
                entry = PortStatus(**alias)
            insert(result["interfaces"], name, entry, row)
        return result
