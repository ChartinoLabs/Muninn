"""Parse IOS-XE show controller VDSL <interface> local output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, read_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controller_vdsl_local import (
        ShowControllerVdslLocalResultWithNulls,
    )


class ShowControllerVdslLocalResult(TypedDict, total=False):
    """Local VDSL SFP and firmware status."""

    sfp_vendor_pid: str
    sfp_vendor_sn: str
    firmware_embedded_in_ios_xe: str
    running_firmware_version: str
    management_link: str
    dsl_status: str
    dumping_internal_info: str
    dying_gasp: str
    dumping_delt_info: str


_LABELS = {
    "SFP Vendor PID": "sfp_vendor_pid",
    "SFP Vendor SN": "sfp_vendor_sn",
    "Firmware embedded in IOS-XE": "firmware_embedded_in_ios_xe",
    "Running Firmware Version": "running_firmware_version",
    "Management Link": "management_link",
    "DSL Status": "dsl_status",
    "Dumping internal info": "dumping_internal_info",
    "Dying Gasp": "dying_gasp",
    "Dumping DELT info": "dumping_delt_info",
}


@register(
    OS.CISCO_IOSXE,
    r"show controllers vdsl (?P<interface>\d+(?:/\d+)*) local",
    doc_template="show controllers vdsl <interface> local",
)
@register(
    OS.CISCO_IOSXE,
    r"show controller VDSL (?P<interface>\d+(?:/\d+)*) local",
    doc_template="show controller VDSL <interface> local",
)
class ShowControllerVdslLocalParser(
    BaseParser[ShowControllerVdslLocalResult, "ShowControllerVdslLocalResultWithNulls"]
):
    """Parse show controller VDSL <interface> local."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllerVdslLocalResult:
        """Read show controller VDSL <interface> local output."""
        fields = read_fields(cli_lines(output), _LABELS, set(), strict=True)
        if not fields:
            raise ValueError("Missing local VDSL information")
        return cast(ShowControllerVdslLocalResult, fields)
