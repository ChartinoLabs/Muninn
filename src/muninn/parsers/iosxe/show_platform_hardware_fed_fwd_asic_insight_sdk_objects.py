"""Parse IOS-XE FED Insight SDK object references."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fed_insight_acl import report
from muninn.parsers.iosxe._fed_insight_l2l3 import MODE, MODE_DOC, SWITCH, SWITCH_DOC
from muninn.parsers.iosxe._fed_punt import HEX
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_sdk_objects import (  # noqa: E501
        ShowFedInsightSdkObjectsResultWithNulls,
    )

ObjectOid = Annotated[str, SchemaDoc("SDK object ID.")]


class Reference(TypedDict):
    """Referenced object type and ID."""

    object_type: str
    oid: NotRequired[str]


class SdkObject(TypedDict):
    """Object cookie, reference, and optional sequence number."""

    number: NotRequired[int]
    cookie: NotRequired[str]
    device: NotRequired[Reference]


class ShowFedInsightSdkObjectsResult(TypedDict):
    """SDK object references."""

    object_type: NotRequired[str]
    objects: dict[ObjectOid, SdkObject]


def _object(
    lines: Lines, objects: dict[str, SdkObject], number: int | None = None
) -> None:
    if first := lines.take(r"cookie:\s*'[^']+"):
        last = lines.expect(r"[^']*'")
        lines.rows.appendleft(first[0] + last[0])
    cookie = lines.value(r"cookie:\s*'(.*)'")
    device = lines.take(rf"device:\s*=oref\('([^']+)',\s*oid=({HEX}|{PLACEHOLDER})\)")
    oid = lines.expect(rf"oid:\s*=({HEX})")
    obj = SdkObject()
    if device:
        obj["device"] = Reference(object_type=device[1])
        if not is_placeholder(device[2]):
            obj["device"]["oid"] = device[2]
    if number is not None:
        obj["number"] = number
    if cookie:
        obj["cookie"] = (
            canonical_interface_name(cookie, os=OS.CISCO_IOSXE)
            if INTERFACE_NAME_RE.fullmatch(cookie)
            else cookie
        )
    add(objects, oid[1], obj, oid[0])


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sdk_object\((?P<otype>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "sdk_object(<otype>)",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"sdk_object\((?P<otype>[^()|\s]+)\)",
    doc_template=MODE_DOC + "sdk_object(<otype>)",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sdk_objects\((?P<otype>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "sdk_objects(<otype>)",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"sdk_objects\((?P<otype>[^()|\s]+)\)",
    doc_template=MODE_DOC + "sdk_objects(<otype>)",
)
class ShowFedInsightSdkObjectsParser(
    BaseParser[
        ShowFedInsightSdkObjectsResult, "ShowFedInsightSdkObjectsResultWithNulls"
    ]
):
    """Parse FED Insight SDK object references."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightSdkObjectsResult:
        """Read SDK object references."""
        lines = report(output)
        result = ShowFedInsightSdkObjectsResult(objects={})
        if title := lines.take(r"# (\S+) object"):
            result["object_type"] = title[1]
            _object(lines, result["objects"])
        else:
            while lines.rows:
                index = lines.expect(rf"- # {NUMBER}")
                _object(lines, result["objects"], int(index[1]) if index[1] else None)
        lines.finish()
        if not result["objects"]:
            raise ValueError("Missing SDK object")
        return result
