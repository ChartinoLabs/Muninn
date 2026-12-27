"""Parse IOS-XE FED Insight IPsec security associations."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    insight_lines,
    table,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ipsec_security_association import (  # noqa: E501
        ShowFedInsightIpsecSecurityAssociationResultWithNulls,
    )


Direction = Annotated[str, SchemaDoc("Traffic direction.")]
Spi = Annotated[str, SchemaDoc("Security parameters index.")]


class Association(TypedDict):
    """Per-direction packet numbers, counters, and key material."""

    esn: NotRequired[bool | str]
    anti_replay: NotRequired[bool | str]
    algorithm: NotRequired[str]
    current_pn: NotRequired[int]
    next_pn: NotRequired[int]
    decrypt_bytes: NotRequired[int]
    decrypt_pkts: NotRequired[int]
    decrypt_errors: NotRequired[int]
    auth_errors: NotRequired[int]
    encrypt_bytes: NotRequired[int]
    encrypt_pkts: NotRequired[int]
    encrypt_errors: NotRequired[int]
    errors: NotRequired[int]
    h_value: NotRequired[str]
    key: NotRequired[str]
    key_extra: NotRequired[str]


class ShowFedInsightIpsecSecurityAssociationResult(TypedDict):
    """IPsec security associations."""

    associations: dict[Direction, dict[Spi, Association]]


_HEADERS = (
    (
        "spi direction esn anti_replay algorithm current_pn decrypt_bytes "
        "decrypt_pkts decrypt_errors auth_errors h_value key key_extra"
    ),
    (
        "spi direction esn algorithm next_pn encrypt_bytes encrypt_pkts "
        "encrypt_errors h_value key key_extra"
    ),
    (
        "spi direction algorithm current_pn decrypt_bytes decrypt_pkts errors "
        "h_value key key_extra"
    ),
    (
        "spi direction algorithm next_pn encrypt_bytes encrypt_pkts errors h_value "
        "key key_extra"
    ),
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ipsec_security_association",
    doc_template=SWITCH_DOC + "ipsec_security_association",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"ipsec_security_association",
    doc_template=MODE_DOC + "ipsec_security_association",
)
class ShowFedInsightIpsecSecurityAssociationParser(
    BaseParser[
        ShowFedInsightIpsecSecurityAssociationResult,
        "ShowFedInsightIpsecSecurityAssociationResultWithNulls",
    ]
):
    """Parse FED Insight IPsec security associations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIpsecSecurityAssociationResult:
        """Read the reported IPsec security associations."""
        # Some captures join the two borders on the same line.
        lines = insight_lines(re.sub(r"(?m)^(\+[-+]*-)\+\+(?=-)", r"\1+\n+", output))
        associations: dict[str, dict[str, Association]] = {}
        while lines.rows:
            for row in table(lines, *_HEADERS):
                direction = row.key("direction", r"\S+")
                entries = associations.setdefault(direction, {})
                add(entries, row.key("spi"), row.entry(Association), row.line)
        if not associations:
            raise ValueError("Missing security associations")
        return {"associations": associations}
