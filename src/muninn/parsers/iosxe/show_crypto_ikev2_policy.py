"""Parse IOS-XE 'show crypto ikev2 policy' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import UNSET, command_body
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_policy import (
        ShowCryptoIkev2PolicyResultWithNulls,
    )


_MATCH = r"Match (fvrf|address local|application type)\s*:\s*(.+)"

PolicyName = Annotated[str, SchemaDoc("IKEv2 policy name.")]


class Policy(TypedDict):
    """Match criteria and proposals for one policy."""

    match_fvrf: NotRequired[str]
    match_address_local: NotRequired[str]
    match_application_type: NotRequired[str]
    proposals: NotRequired[list[str]]


class ShowCryptoIkev2PolicyResult(TypedDict):
    """IKEv2 policies by name."""

    policies: dict[PolicyName, Policy]


@register(OS.CISCO_IOSXE, "show crypto ikev2 policy")
class ShowCryptoIkev2PolicyParser(
    BaseParser[ShowCryptoIkev2PolicyResult, "ShowCryptoIkev2PolicyResultWithNulls"]
):
    """Parse IKEv2 policy settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2PolicyResult:
        """Collect match criteria and preserve proposal order."""
        lines = Lines(command_body(output, cls.command))
        policies: dict[str, Policy] = {}
        while lines.rows:
            header = lines.expect(r"IKEv2 policy\s*:\s*(\S+)")
            if header[1] in policies:
                raise ValueError(f"Duplicate IKEv2 policy: {header[0]}")
            matches: dict[str, str] = {}
            while row := lines.take(_MATCH):
                key = "match_" + row[1].replace(" ", "_")
                if key in matches:
                    raise ValueError(f"Duplicate IKEv2 policy match: {row[0]}")
                matches[key] = row[2]
            policy = cast(
                Policy,
                {key: value for key, value in matches.items() if has_value(value)},
            )
            while row := lines.take(r"Proposal\s*:\s*(.+)"):
                if row[1].casefold() not in UNSET:
                    policy.setdefault("proposals", []).append(row[1])
            if not policy:
                raise ValueError(f"Missing IKEv2 policy settings: {lines.next_line}")
            policies[header[1]] = policy
        return ShowCryptoIkev2PolicyResult(policies=policies)
