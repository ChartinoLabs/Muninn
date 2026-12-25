"""Parse NX-OS 'show macsec policy' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.parsers.nxos._fields import add_field, table_cells, table_lines
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_macsec_policy import ShowMacsecPolicyResultWithNulls


PolicyName = Annotated[str, SchemaDoc("MACsec policy name.")]


class MacsecPolicy(TypedDict, total=False):
    """Policy parameters and optional cipher and QKD profile tables."""

    cipher: str
    priority: int
    window: int
    offset: int
    security: str
    sak_rekey_time: int | str
    icv_indicator: str
    include_sci: str
    ppk_crypto_qkd_profile_name: str
    enforce_peer_cipher_suites: list[str]


class ShowMacsecPolicyResult(TypedDict):
    """MACsec policies by name."""

    policies: dict[PolicyName, MacsecPolicy]


_HEADERS = {
    "MACSec Policy Cipher Pri Window Offset Security "
    "SAK Rekey time ICV Indicator Include-SCI": "policy",
    "MACSec Policy Cipher-Suite Enforce-Peer": "suites",
    "MACSec Policy PPK Crypto-QKD-Profile Name": "profile",
}
_COLUMNS = (
    "cipher",
    "priority",
    "window",
    "offset",
    "security",
    "sak_rekey_time",
    "icv_indicator",
    "include_sci",
)


def _read_row(
    policies: dict[str, MacsecPolicy], table: str, line: str, positions: tuple[int, ...]
) -> None:
    name, *values = line.split()
    if not values or placeholder(name):
        raise ValueError(f"Invalid policy: {line}")
    if table == "policy":
        name, *values = table_cells(line, positions)
        fields: dict[str, object] = {}
        for key, value in zip(_COLUMNS, values, strict=True):
            add_field(fields, MacsecPolicy, key, value, line)
        insert(policies, name, cast(MacsecPolicy, fields), line)
    elif name in policies and table == "suites":
        suites = [value for value in values if not placeholder(value)]
        if suites:
            insert(
                cast(dict[str, object], policies[name]),
                "enforce_peer_cipher_suites",
                suites,
                line,
            )
    elif name in policies and table == "profile" and len(values) == 1:
        add_field(
            cast(dict[str, object], policies[name]),
            MacsecPolicy,
            "ppk_crypto_qkd_profile_name",
            values[0],
            line,
        )
    else:
        raise ValueError(f"Unexpected policy row: {line}")


@register(
    OS.CISCO_NXOS,
    r"show macsec policy (?P<policy_name>[^\s|]+)",
    doc_template="show macsec policy <policy-name>",
)
@register(OS.CISCO_NXOS, "show macsec policy")
class ShowMacsecPolicyParser(
    BaseParser[ShowMacsecPolicyResult, "ShowMacsecPolicyResultWithNulls"]
):
    """Parse 'show macsec policy'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacsecPolicyResult:
        """Read the CLI output."""
        policies: dict[str, MacsecPolicy] = {}
        table = ""
        positions: tuple[int, ...] = ()
        for line in table_lines(
            output, r"show macsec policy(?: [^\s|]+)?", identifier=r"[^\s-]\S{31,}"
        ):
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if header := _HEADERS.get(" ".join(line.split())):
                table = header
                if table == "policy":
                    positions = tuple(
                        line.index(label)
                        for label in (
                            "MACSec",
                            "Cipher",
                            "Pri",
                            "Window",
                            "Offset",
                            "Security",
                            "SAK",
                            "ICV",
                            "Include-SCI",
                        )
                    )
            else:
                _read_row(policies, table, line, positions)
        if not policies:
            raise ValueError("Missing MACsec policies")
        return {"policies": policies}
