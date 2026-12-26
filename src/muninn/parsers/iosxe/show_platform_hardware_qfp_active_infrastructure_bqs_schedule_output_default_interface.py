"""Parse IOS-XE QFP default BQS output schedules."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._qfp_bqs import (
    BqsInterface,
    Index,
    SoftwareControl,
    interfaces,
    specifics,
)
from muninn.parsers.iosxe._qfp_fields import fields
from muninn.parsers.iosxe._security import PLACEHOLDER, has_value
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_infrastructure_bqs_schedule_output_default_interface import (  # noqa: E501
        ShowQfpBqsScheduleOutputDefaultResultWithNulls,
    )


class ScheduleControl(SoftwareControl, total=False):
    """Schedule identifiers and software control parameters."""

    sid: str
    evfc_fc_id: str
    fc_sid: str
    obj_id: str
    parent_obj_id: str
    num_entries_active: int
    num_children_max: int
    presize_hint: int
    service_fragment: bool | str


class RemScheduleInfo(TypedDict, total=False):
    """REM schedule parameters."""

    mode: int
    exponent: int
    pdud: int
    pidl: int
    pe: int
    cp_ena: bool | str
    cp_vld: int
    cp_val: int
    congested: int
    evfc_id: str
    evfc_spd_grp: int
    fc: int
    sfc: int
    cvt: int
    sv_or_p3_cvt: int


class Schedule(TypedDict):
    """One output schedule and its control information."""

    sid: NotRequired[str]
    name: NotRequired[str]
    software_control_type: NotRequired[str]
    software_control_info: NotRequired[ScheduleControl]
    rem_schedule_info: NotRequired[RemScheduleInfo]


class ScheduleInterface(BqsInterface):
    """BQS interface and output schedules."""

    schedules: dict[Index, Schedule]


class ShowQfpBqsScheduleOutputDefaultResult(TypedDict):
    """Schedule details by interface and index."""

    interfaces: dict[InterfaceName, ScheduleInterface]


def _schedules(rows: list[str]) -> dict[str, Schedule]:
    schedules: dict[str, Schedule] = {}
    for index, kind, control, rem in specifics(
        rows, "Schedule", "SID", "REM Schedule Info:"
    ):
        schedule = Schedule()
        if control is not None:
            # The active/inactive child counts are blank in the PARQ layout.
            blank = rf"total_children \(act/inact\):\s*{PLACEHOLDER}?\s*(?:,\s*|$)"
            schedule["software_control_info"] = fields(
                (re.sub(blank, "", row) for row in control), ScheduleControl
            )
        if has_value(index[2]):
            schedule["sid"] = index[2]
        if has_value(index[3]):
            schedule["name"] = index[3]
        if kind:
            schedule["software_control_type"] = kind
        if rem is not None:
            schedule["rem_schedule_info"] = fields(rem, RemScheduleInfo)
        add(schedules, index[1], schedule, index[0])
    if not schedules:
        raise ValueError("Missing BQS schedule details")
    return schedules


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active "
    "infrastructure bqs schedule output default interface "
    rf"(?P<interface>{PORT_ARGUMENT})",
    doc_template="show platform hardware qfp active "
    "infrastructure bqs schedule output default interface <interface>",
)
class ShowQfpBqsScheduleOutputDefaultParser(
    BaseParser[
        ShowQfpBqsScheduleOutputDefaultResult,
        "ShowQfpBqsScheduleOutputDefaultResultWithNulls",
    ]
):
    """Parse QFP default BQS output schedules."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpBqsScheduleOutputDefaultResult:
        """Read PARQ and REM schedules."""
        result = ShowQfpBqsScheduleOutputDefaultResult(interfaces={})
        for name, header, body in interfaces(cli_lines(output)):
            entry = ScheduleInterface(**header, schedules=_schedules(body))
            add(result["interfaces"], name, entry, name)
        if not result["interfaces"]:
            raise ValueError("Missing BQS interfaces")
        return result
