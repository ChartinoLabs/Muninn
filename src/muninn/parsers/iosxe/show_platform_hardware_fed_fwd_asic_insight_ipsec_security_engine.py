"""Parse IOS-XE FED Insight IPsec security engines."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ipsec_security_engine import (  # noqa: E501
        ShowFedInsightIpsecSecurityEngineResultWithNulls,
    )


EngineId = Annotated[str, SchemaDoc("Security engine ID.")]


class Engine(TypedDict):
    """IPsec security engines."""

    security_engine_handler_oid: NotRequired[str]
    security_system_port_gid: NotRequired[str]
    security_system_port_cookie: NotRequired[str]
    security_port_oid: NotRequired[str]


class ShowFedInsightIpsecSecurityEngineResult(TypedDict):
    """IPsec security engines."""

    engines: dict[EngineId, Engine]


_HEADER = (
    "security_engine_id security_engine_handler_oid security_system_port_gid "
    "security_system_port_cookie security_port_oid"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ipsec_security_engine",
    doc_template=SWITCH_DOC + "ipsec_security_engine",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"ipsec_security_engine",
    doc_template=MODE_DOC + "ipsec_security_engine",
)
class ShowFedInsightIpsecSecurityEngineParser(
    BaseParser[
        ShowFedInsightIpsecSecurityEngineResult,
        "ShowFedInsightIpsecSecurityEngineResultWithNulls",
    ]
):
    """Parse FED Insight IPsec security engines."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIpsecSecurityEngineResult:
        """Read the reported IPsec security engines."""
        engines: dict[str, Engine] = {}
        for row in rows(output, _HEADER):
            gid = row.key("security_engine_id")
            add(engines, gid, row.entry(Engine), row.line)
        return {"engines": engines}
