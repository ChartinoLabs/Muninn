"""Parse Cisco ASA ``show crypto ikev1 sa detail``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import CELL, add, sparse_row
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_crypto_ikev1_sa_detail import (
        ShowCryptoIkev1SaDetailResultWithNulls,
    )


class IkeSa(TypedDict):
    """Peer identity and negotiation parameters."""

    type: NotRequired[str]
    direction: NotRequired[str]
    rekey: NotRequired[str]
    state: NotRequired[str]
    encryption: NotRequired[str]
    hash: NotRequired[str]
    auth: NotRequired[str]
    lifetime: NotRequired[int | str]


class ShowCryptoIkev1SaDetailResult(TypedDict):
    """Peer addresses and their numbered associations."""

    associations: dict[
        NeighborAddress, dict[Annotated[str, SchemaDoc("Printed IKE number.")], IkeSa]
    ]


_FIELDS = (
    "type",
    "direction",
    "rekey",
    "state",
    "encryption",
    "hash",
    "auth",
    "lifetime",
)
_ROW = re.compile(rf"(\d+)\s+({IPV4_ADDRESS})" + rf"\s+({CELL})" * len(_FIELDS))


@register(OS.CISCO_ASA, "show crypto ikev1 sa detail")
class ShowCryptoIkev1SaDetailParser(
    BaseParser[ShowCryptoIkev1SaDetailResult, "ShowCryptoIkev1SaDetailResultWithNulls"]
):
    """Parser for Cisco ASA ``show crypto ikev1 sa detail``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev1SaDetailResult:
        """Parse ``show crypto ikev1 sa detail`` CLI output."""
        result = ShowCryptoIkev1SaDetailResult(associations={})
        offsets = ()
        for line in cli_lines(output):
            if (
                line.split()
                == "IKE Peer Type Dir Rky State Encrypt Hash Auth Lifetime".split()
            ):
                offsets = tuple(
                    m.start() - line.index("Type") - 1
                    for m in list(re.finditer(r"\S+", line))[2:]
                )
                continue
            # The peer can overflow the header width. Align from the type.
            if offsets and (prefix := re.match(rf"\d+\s+{IPV4_ADDRESS}\s", line)):
                line = sparse_row(line, tuple(prefix.end() + i for i in offsets))
            if not (m := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid IKE association: {line}")
            entry = IkeSa()
            for key, value in zip(_FIELDS, m.groups()[2:], strict=True):
                if not is_unset(value):
                    cast(dict, entry)[key] = (
                        int(value) if key == "lifetime" and value.isdecimal() else value
                    )
            add(result["associations"].setdefault(m[2], {}), m[1], entry, line)
        if not result["associations"]:
            raise ValueError("No IKE associations")
        return result
