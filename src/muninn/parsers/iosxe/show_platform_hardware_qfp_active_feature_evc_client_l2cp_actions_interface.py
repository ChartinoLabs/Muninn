"""Parse IOS-XE QFP evc client l2cp-actions interface output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import Protocol
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_evc_client_l2cp_actions_interface import (  # noqa: E501
        QfpEvcClientL2cpActionsInterfaceResultWithNulls,
    )


class QfpEvcClientL2cpActionsInterfaceResult(TypedDict):
    """EFP L2CP actions by protocol."""

    actions: dict[Protocol, str]


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature evc client l2cp-actions interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show platform hardware qfp active feature "
    "evc client l2cp-actions interface <interface>",
)
class ShowQfpEvcClientL2cpActionsInterfaceParser(
    BaseParser[
        QfpEvcClientL2cpActionsInterfaceResult,
        "QfpEvcClientL2cpActionsInterfaceResultWithNulls",
    ]
):
    """Parse QFP evc client l2cp-actions interface output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> QfpEvcClientL2cpActionsInterfaceResult:
        """Read the CLI output."""
        lines = Lines(
            output,
            "show platform hardware qfp active feature "
            rf"evc client l2cp-actions interface {INTERFACE_ARGUMENT}",
        )
        lines.expect(r"EFP L2CP actions")
        actions: dict[str, str] = {}
        while lines.rows:
            row = lines.expect(r"([^\s:]+)\s*:\s*(.+)")
            if has_value(row[2]):
                add(actions, row[1], row[2], row[0])
        if not actions:
            raise ValueError("Missing EFP L2CP actions")
        return {"actions": actions}
