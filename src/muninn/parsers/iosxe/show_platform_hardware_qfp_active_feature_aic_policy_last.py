"""Parse IOS-XE QFP AIC policy details."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_aic_policy_last import (  # noqa: E501
        QfpAicPolicyLastResultWithNulls,
    )


ClassId = Annotated[str, SchemaDoc("Policy class ID.")]


class PolicyClass(TypedDict):
    """Actions for one policy class."""

    actions: NotRequired[int]


class QfpAicPolicyLastResult(TypedDict):
    """Last AIC policy and its class list."""

    protocol: str
    cg_id: NotRequired[str]
    label: NotRequired[int]
    pid: NotRequired[int]
    dirty_flag: NotRequired[bool | str]
    number_of_classes: NotRequired[int]
    classes: dict[ClassId, PolicyClass]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature "
    r"aic (?P<protocol>[^|\s]+) policy last",
    doc_template="show platform hardware qfp active feature aic <protocol> policy last",
)
class QfpAicPolicyLastParser(
    BaseParser[QfpAicPolicyLastResult, "QfpAicPolicyLastResultWithNulls"]
):
    """Parse AIC policy details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAicPolicyLastResult:
        """Read AIC policy details from CLI output."""
        lines = Lines(
            output, r"show platform hardware qfp active feature aic \S+ policy last"
        )
        protocol = lines.expect(r"AIC (\S+) policy detail")[1]
        result = QfpAicPolicyLastResult(protocol=protocol, classes={})
        if cg_id := lines.value(rf"Cg id:\s*({NUMBER})"):
            result["cg_id"] = cg_id
        if (label := lines.number(r"Label:\s*(.+)")) is not None:
            result["label"] = label
        if (pid := lines.number(r"Pid:\s*(.+)")) is not None:
            result["pid"] = pid
        if flag := lines.value(rf"Dirty flag:\s*({CELL})"):
            result["dirty_flag"] = {"true": True, "false": False}.get(
                flag.lower(), flag
            )
        if (count := lines.number(r"Number of classes:\s*(.+)")) is not None:
            result["number_of_classes"] = count
        lines.expect("Class list")
        lines.expect(r"Class id\s+Actions")
        lines.expect(SEPARATOR_DASH)
        while lines.rows:
            row = lines.expect(rf"(\d+)(?:\s+({NUMBER}))?")
            entry = PolicyClass(**counters(actions=row[2] or ""))
            add(result["classes"], row[1], entry, row[0])
        if not result["classes"] and result.get("number_of_classes") != 0:
            raise ValueError("Missing AIC class rows")
        return result
