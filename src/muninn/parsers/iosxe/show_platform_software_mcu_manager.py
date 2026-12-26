"""Parse IOS-XE MCU manager counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_mcu_manager import (
        ShowMcuManagerResultWithNulls,
    )

ManagerId = Annotated[str, SchemaDoc("Manager identifier.")]
Application = Annotated[str, SchemaDoc("MCU application name.")]


class Commands(TypedDict, total=False):
    """Command counts for one application."""

    tx_cmd_cnt: int
    rx_cmd_cnt: int
    tx_cmd_ignore: int
    tx_cmd_q_full: int


class Manager(TypedDict):
    """Application and transport counters."""

    applications: NotRequired[dict[Application, Commands]]
    tx_reg_cnt: NotRequired[int]
    rx_reg_cnt: NotRequired[int]
    tx_reg_ignore: NotRequired[int]
    tx_reg_q_full: NotRequired[int]
    rx_invalid_frame: NotRequired[int]
    rx_invalid_app: NotRequired[int]
    rx_invalid_seq: NotRequired[int]
    rx_invalid_checksum: NotRequired[int]
    nack_cnt: NotRequired[int]
    send_break_count: NotRequired[int]
    early_send_break_count: NotRequired[int]
    retransmission_cnt: NotRequired[int]


class ShowMcuManagerResult(TypedDict):
    """Counters by manager ID."""

    managers: dict[ManagerId, Manager]


_COUNTERS = (
    "Tx reg cnt",
    "Rx reg cnt",
    "Tx reg ignore",
    "Tx reg Q full",
    "Rx invalid frame",
    "Rx invalid App",
    "Rx invalid Seq",
    "Rx invalid checksum",
    "Nack cnt",
    "Send Break count",
    "Early Send Break count",
    "Retransmission cnt",
)


def _manager(rows: list[str]) -> Manager:
    apps: dict[str, dict[str, int]] = {}
    values: dict[str, int] = {}
    for line in rows:
        if row := re.fullmatch(
            r"(Tx cmd cnt|Rx cmd cnt|Tx cmd ignore|Tx cmd Q full)"
            rf"\s+(\S+) App\s+{NUMBER}",
            line,
        ):
            target = apps.setdefault(row[2], {})
            value = row[3]
        elif (row := re.fullmatch(rf"(.+?)\s+{NUMBER}", line)) and row[1] in _COUNTERS:
            target = values
            value = row[2]
        else:
            raise ValueError(f"Invalid manager counter: {line}")
        if value:
            add(target, row[1].lower().replace(" ", "_"), int(value), line)
    return cast(Manager, {"applications": apps, **values} if apps else values)


@register(
    OS.CISCO_IOSXE,
    r"show platform software mcu switch (?P<switch>\d+) R0 manager 0",
    doc_template="show platform software mcu switch <switch> R0 manager 0",
)
class ShowMcuManagerParser(
    BaseParser[ShowMcuManagerResult, "ShowMcuManagerResultWithNulls"]
):
    """Parse MCU manager counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowMcuManagerResult:
        """Read MCU manager counters."""
        result = ShowMcuManagerResult(managers={})
        for header, body in blocks(cli_lines(output), r"showing manager info:\s*(\d+)"):
            if not body:
                raise ValueError(f"Missing manager counters: {header[0]}")
            add(result["managers"], header[1], _manager(body), header[0])
        if not result["managers"]:
            raise ValueError("Missing manager information")
        return result
