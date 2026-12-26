"""Parser for 'show chassis fpc pic-status' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._chassis import SlotNumber, check_new, lines, present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_fpc_pic_status import (
        ShowChassisFpcPicStatusResultWithNulls,
    )


class PicStatus(TypedDict):
    """State and type of an installed PIC."""

    state: NotRequired[str]
    type: NotRequired[str]


class FpcStatus(PicStatus):
    """FPC state, type, and installed PICs."""

    pics: NotRequired[dict[SlotNumber, PicStatus]]


class ShowChassisFpcPicStatusResult(TypedDict):
    """FPC and PIC states by slot."""

    slots: dict[SlotNumber, FpcStatus]


_ROW = re.compile(r"(Slot|PIC)\s+(\d+)\s+(.+?)(?:\s{2,}(.+))?")


@register(OS.JUNIPER_JUNOS, "show chassis fpc pic-status")
class ShowChassisFpcPicStatusParser(
    BaseParser[ShowChassisFpcPicStatusResult, "ShowChassisFpcPicStatusResultWithNulls"]
):
    """Parse 'show chassis fpc pic-status' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowChassisFpcPicStatusResult:
        """Parse the CLI output."""
        slots: dict[str, FpcStatus] = {}
        current = None
        for line in lines(output, cls.command):
            match = _ROW.fullmatch(line.strip())
            if not match:
                raise ValueError(f"Invalid slot status: {line}")
            kind, slot, state, model = match.groups()
            if kind == "Slot":
                check_new(slots, slot, line)
                current = slots[slot] = FpcStatus()
                entry: PicStatus = current
            elif current is not None:
                pics = current.setdefault("pics", {})
                check_new(pics, slot, line)
                entry = pics[slot] = PicStatus()
            else:
                raise ValueError(f"PIC without FPC: {line}")
            # The type starts in column 23 even when the state fills its column.
            if not model and state[12:13] == " ":
                state, model = state[:13].rstrip(), state[13:]
            if present(state):
                entry["state"] = state
            if model and present(model):
                entry["type"] = model
        if not slots:
            raise ValueError("No FPC slots found")
        return {"slots": slots}
