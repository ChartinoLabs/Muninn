"""Parse OneAccess OneOS 'show cellular-radio equipment' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    insert,
    labeled,
    lines,
    present,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_cellular_radio_equipment import (
        ShowCellularRadioEquipmentResultWithNulls,
    )

SlotId = Annotated[str, SchemaDoc("SIM card slot number.")]


class Modem(TypedDict):
    """Modem identifiers and firmware."""

    manufacturer: NotRequired[str]
    equipment: NotRequired[str]
    boot_revision: NotRequired[str]
    revision: NotRequired[str]
    imei: NotRequired[str]


class Sim(TypedDict):
    """SIM card information."""

    slots: NotRequired[dict[SlotId, str]]
    active_slot: NotRequired[int]
    status: NotRequired[str]
    imsi: NotRequired[str]
    iccid: NotRequired[str]


class ShowCellularRadioEquipmentResult(TypedDict):
    """Radio modem, SIM, and PIN information."""

    modem: NotRequired[Modem]
    sim: NotRequired[Sim]
    pin_code_status: NotRequired[str]


_MODEM = {
    "Manufacturer identification": "manufacturer",
    "Equipment information": "equipment",
    "Boot revision identification": "boot_revision",
    "Revision identification": "revision",
    "Equipment information (IMEI)": "imei",
}
_SIM = {
    "Active SIM slot": "active_slot",
    "SIM card status": "status",
    "SIM International Mobile Subscriber Identity IMSI": "imsi",
    "Integrated Circuit Card ID": "iccid",
}


def _sim(rows: list[str]) -> dict:
    result: dict = {}
    other = []
    for row in rows:
        if m := re.fullmatch(r"SIM card slot (\d+)\s*:\s*(.+)", row):
            if present(m[2]):
                insert(result.setdefault("slots", {}), m[1], m[2], row)
        else:
            other.append(row)
    result.update(labeled(other, _SIM, {"active_slot": int}))
    return result


@register(OS.ONEACCESS_ONEOS, "show cellular-radio equipment")
class ShowCellularRadioEquipmentParser(
    BaseParser[
        ShowCellularRadioEquipmentResult, "ShowCellularRadioEquipmentResultWithNulls"
    ]
):
    """Parse 'show cellular-radio equipment'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCellularRadioEquipmentResult:
        """Read radio modem, SIM, and PIN information."""
        result: dict = {}
        for head, rows in blocks(
            lines(output, cls.command),
            r"(Cellular Radio Modem|SIM Card|PIN) Information",
        ):
            if head[1] == "SIM Card":
                insert(result, "sim", _sim(rows), head[0])
            elif head[1] == "PIN":
                for name, value in labeled(
                    rows, {"PIN code status": "pin_code_status"}
                ).items():
                    insert(result, name, value, head[0])
            else:
                insert(result, "modem", labeled(rows, _MODEM), head[0])
        if not any(result.values()):
            raise ValueError("Missing radio equipment")
        return cast(ShowCellularRadioEquipmentResult, result)
