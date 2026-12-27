"""Parse IOS-XE FED resource handles."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH, Asic, rows
from muninn.parsers.iosxe._fed_ifm import entry
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    counter_value,
    named_blocks,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_abstraction_print_resource_handle import (  # noqa: E501
        ShowFedAsicResourceHandleResultWithNulls,
    )


Attribute = Annotated[str, SchemaDoc("Resource attribute name.")]


class Check(TypedDict):
    """Printed value and comparison status."""

    value: NotRequired[int | str]
    status: NotRequired[str]


class Hardware(TypedDict):
    """Hardware indices and state manager handle."""

    index_asic: int
    index: str
    mtu_index_l3u_ri_index_asic: int
    mtu_index_l3u_ri_index: str
    sm_asic: int
    sm_handle: str


class ShowFedAsicResourceHandleResult(TypedDict):
    """Resource metadata, hardware handles, and per-instance checks."""

    handle: str
    res_type: str
    res_switch_num: int
    asic_num: int
    feature_id: str
    lkp_ftr_id: str
    ref_count: NotRequired[int]
    priv_ri_priv_si_handle: NotRequired[str]
    hardware: Hardware
    instances: dict[Asic, dict[Attribute, Check]]


def _checks(body: list[str]) -> dict[str, Check]:
    checks: dict[str, Check] = {}
    for line in body:
        match = re.fullmatch(rf"(\S+)\s+value\s+({CELL})(?:\s+(.+))?", line)
        if not match:
            raise ValueError(f"Invalid resource check: {line}")
        check = entry(Check, "value status", [match[2], match[3] or ""], line)
        if match[1].endswith(("_MASK", "_ID")) and "value" in check:
            check["value"] = match[2]
        add(checks, match[1], check, line)
    if not checks:
        raise ValueError("Missing resource checks")
    return checks


@register(
    OS.CISCO_IOSXE,
    SWITCH
    + (
        r"fwd-asic abstraction print-resource-handle (?P<handle>[^\s|]+) "
        r"(?P<value>[^\s|]+)"
    ),
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic abstraction "
        "print-resource-handle <handle> <value>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE
    + (
        r"fwd-asic abstraction print-resource-handle (?P<handle>[^\s|]+) "
        r"(?P<value>[^\s|]+)"
    ),
    doc_template=(
        "show platform hardware fed <mode> fwd-asic abstraction "
        "print-resource-handle <handle> <value>"
    ),
)
class ShowFedAsicResourceHandleParser(
    BaseParser[
        ShowFedAsicResourceHandleResult, "ShowFedAsicResourceHandleResultWithNulls"
    ]
):
    """Parse FED resource handles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicResourceHandleResult:
        """Read resource handles."""
        lines = Lines.from_rows(rows(output))
        head = lines.expect(
            r"Handle:(\S+) Res-Type:(\S+) Res-Switch-Num:(\d+) Asic-Num:(\d+) "
            rf"Feature-ID:(\S+) Lkp-ftr-id:(\S+) ref_count:({NUMBER})"
        )
        hw = lines.expect(
            r"priv_ri/priv_si Handle:\s*(\(nil\)|0x[\da-fA-F]+)"
            r"Hardware Indices/Handles:\s*index(\d+):(\S+)\s+"
            r"mtu_index/l3u_ri_index(\d+):(\S+)\s+sm handle \[ASIC (\d+)\]:\s*(\S+)"
        )
        hardware = Hardware(
            index_asic=int(hw[2]),
            index=hw[3],
            mtu_index_l3u_ri_index_asic=int(hw[4]),
            mtu_index_l3u_ri_index=hw[5],
            sm_asic=int(hw[6]),
            sm_handle=hw[7],
        )
        sections = named_blocks(
            lines.rows,
            re.compile(r"Brief Resource Information \(ASIC_INSTANCE# (\d+)\)"),
        )
        result = ShowFedAsicResourceHandleResult(
            handle=head[1],
            res_type=head[2],
            res_switch_num=int(head[3]),
            asic_num=int(head[4]),
            feature_id=head[5],
            lkp_ftr_id=head[6],
            hardware=hardware,
            instances={k: _checks(v) for k, v in sections.items()},
        )
        if (count := counter_value(head[7], head[0])) is not None:
            result["ref_count"] = count
        if hw[1] != "(nil)":
            result["priv_ri_priv_si_handle"] = hw[1]
        return result
