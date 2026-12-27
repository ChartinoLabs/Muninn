"""Parse IOS-XE FED Insight LAG status."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    SWITCH,
    SWITCH_DOC,
    LagGid,
    records,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ifm_lag_status import (  # noqa: E501
        ShowFedInsightIfmLagStatusResultWithNulls,
    )


class Lag(TypedDict):
    """LAG status."""

    member_count: NotRequired[int]
    lag_cookie: NotRequired[str]
    ordering_mode: NotRequired[str]
    lb_mode: NotRequired[str]
    egress_tm_enable: NotRequired[bool | str]


class ShowFedInsightIfmLagStatusResult(TypedDict):
    """LAG status."""

    lags: dict[LagGid, Lag]


_COLUMNS = {
    "lag_gid": "lag_gid",
    "lag_members": "member_count",
    "lag_info": "lag_cookie ordering_mode lb_mode egress_tm_enable",
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ifm_lag_status\((?P<lag_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ifm_lag_status(<lag-gid>)",
)
class ShowFedInsightIfmLagStatusParser(
    BaseParser[
        ShowFedInsightIfmLagStatusResult, "ShowFedInsightIfmLagStatusResultWithNulls"
    ]
):
    """Parse FED Insight LAG status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.LAG}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIfmLagStatusResult:
        """Read the reported LAG status."""
        lags: dict[str, Lag] = {}
        for row in records(output, _COLUMNS, "lag_gid"):
            gid = row.key("lag_gid")
            add(lags, gid, row.entry(Lag), row.line)
        return {"lags": lags}
