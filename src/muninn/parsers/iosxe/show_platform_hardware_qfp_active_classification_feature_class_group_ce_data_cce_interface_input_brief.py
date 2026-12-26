"""Parse IOS-XE QFP classification key fields."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._qfp_datapath import count_fields
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_classification_feature_class_group_ce_data_cce_interface_input_brief import (  # noqa: E501
        ShowQfpCceInterfaceBriefResultWithNulls,
    )


KeyIndex = Annotated[str, SchemaDoc("Index printed in key(n).")]


class KeyField(TypedDict):
    """One field in the classification key."""

    name: str
    key_position: NotRequired[int]
    width: NotRequired[int]


class ShowQfpCceInterfaceBriefResult(TypedDict):
    """Classification group and key layout."""

    class_group: str
    key_type: str
    number_of_fields: NotRequired[int]
    cpp_index: NotRequired[int]
    keys: dict[KeyIndex, KeyField]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active classification feature class-group "
    r"ce_data cce (?P<cce_id>\d+) interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) input brief",
    doc_template=(
        "show platform hardware qfp active classification feature class-group "
        "ce_data cce <cce-id> interface <interface> input brief"
    ),
)
class ShowQfpCceInterfaceBriefParser(
    BaseParser[
        ShowQfpCceInterfaceBriefResult, "ShowQfpCceInterfaceBriefResultWithNulls"
    ]
):
    """Parse QFP classification key fields."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpCceInterfaceBriefResult:
        """Read classification key fields from the CLI output."""
        lines = cli_lines(output)
        if len(lines) < 4:
            raise ValueError(f"Incomplete classification key: {lines}")
        group = re.fullmatch(r"QFP classification class group (.+)", lines[0])
        key = re.fullmatch(r"(.+) Key:", lines[2])
        info = re.fullmatch(
            rf"number of fields:\s*{NUMBER},\s*cpp_idx:\s*{NUMBER}", lines[3]
        )
        if (
            not group
            or not re.fullmatch(r"class-group\s*:", lines[1])
            or not key
            or not info
        ):
            raise ValueError(f"Invalid classification key: {lines[:4]}")
        keys: dict[str, KeyField] = {}
        for line in lines[4:]:
            match = re.fullmatch(
                rf"key\((\d+)\):\s*(\S+)\s+key pos:\s*{NUMBER},\s*width:\s*{NUMBER}",
                line,
            )
            if not match:
                raise ValueError(f"Invalid key field: {line}")
            add(
                keys,
                match[1],
                KeyField(
                    name=match[2],
                    **count_fields(match.groups()[2:], "key_position", "width"),
                ),
                line,
            )
        if not keys and info[1] != "0":
            raise ValueError("Missing key fields")
        return {
            "class_group": group[1],
            "key_type": key[1],
            **count_fields(info.groups(), "number_of_fields", "cpp_index"),
            "keys": keys,
        }
