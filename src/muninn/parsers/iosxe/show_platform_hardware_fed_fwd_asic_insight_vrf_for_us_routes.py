"""Parse IOS-XE FED Insight local routes by For-Us object."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    SWITCH,
    SWITCH_DOC,
    IpVersion,
    VrfGid,
    rows,
)
from muninn.parsers.iosxe._fields import add, counter_value, is_placeholder
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_vrf_for_us_routes import (  # noqa: E501
        ShowFedInsightVrfForUsRoutesResultWithNulls,
    )


ForUsOid = Annotated[str, SchemaDoc("For-Us object ID.")]


class Route(TypedDict):
    """User data may be absent even when the prefix is present."""

    user_data: NotRequired[str]


class ForUs(TypedDict):
    """Reference count and local route user data indexed by prefix."""

    ref_count: NotRequired[int]
    vrfs: dict[VrfGid, dict[IpVersion, dict[Prefix, Route]]]


class ShowFedInsightVrfForUsRoutesResult(TypedDict):
    """Local routes by For-Us object."""

    objects: dict[ForUsOid, ForUs]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"vrf_for_us_routes",
    doc_template=SWITCH_DOC + "vrf_for_us_routes",
)
class ShowFedInsightVrfForUsRoutesParser(
    BaseParser[
        ShowFedInsightVrfForUsRoutesResult,
        "ShowFedInsightVrfForUsRoutesResultWithNulls",
    ]
):
    """Parse FED Insight local routes by For-Us object."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightVrfForUsRoutesResult:
        """Read the reported local routes by For-Us object."""
        objects: dict[str, ForUs] = {}
        current = None
        for row in rows(
            output, "for_us_oid ref_count vrf_gid ip_version ip_prefix user_data"
        ):
            if row.fields["for_us_oid"]:
                current = ForUs(vrfs={})
                add(objects, row.key("for_us_oid"), current, row.line)
                count = counter_value(row.fields["ref_count"], row.line)
                if count is not None:
                    current["ref_count"] = count
            elif current is None or row.fields["ref_count"]:
                raise ValueError(f"Invalid For-Us continuation: {row.line}")
            versions = current["vrfs"].setdefault(row.key("vrf_gid"), {})
            routes = versions.setdefault(row.key("ip_version"), {})
            prefix = row.key("ip_prefix", rf"{IP_ADDRESS}/\d+")
            route = Route()
            if not is_placeholder(row.fields["user_data"]):
                route["user_data"] = row.key("user_data")
            add(routes, prefix, route, row.line)
        return {"objects": objects}
