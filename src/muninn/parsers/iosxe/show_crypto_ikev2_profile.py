"""Parse IOS-XE 'show crypto ikev2 profile' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER, UNSET, command_body
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME_RE, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_profile import (
        ShowCryptoIkev2ProfileResultWithNulls,
    )


ProfileName = Annotated[str, SchemaDoc("IKEv2 profile name.")]
IdentityAddress = Annotated[
    str, SchemaDoc("Identity IPv4 address, mapped to its mask.")
]


class MatchCriteria(TypedDict):
    """Identity and local match criteria."""

    fvrf: NotRequired[str]
    local_address_interface: NotRequired[str]
    identity_addresses: NotRequired[dict[IdentityAddress, str]]
    certificate_maps: NotRequired[str]


class Dpd(TypedDict, total=False):
    """Dead peer detection settings."""

    interval: int
    retry_interval: int
    mode: str


class Profile(TypedDict):
    """Settings and references for an IKEv2 profile."""

    shutdown: NotRequired[bool]
    ref_count: NotRequired[int]
    match_criteria: NotRequired[MatchCriteria]
    local_identity: NotRequired[str]
    remote_identity: NotRequired[str]
    local_authentication_method: NotRequired[str]
    remote_authentication_methods: NotRequired[str]
    eap_options: NotRequired[str]
    keyring: NotRequired[str]
    trustpoints: NotRequired[str]
    lifetime_seconds: NotRequired[int]
    dpd: NotRequired[Dpd]
    nat_keepalive: NotRequired[str]
    ivrf: NotRequired[str]
    virtual_template: NotRequired[str]
    mode_auto: NotRequired[str]
    aaa_anyconnect_eap_authentication_mlist: NotRequired[str]
    aaa_eap_authentication_mlist: NotRequired[str]
    aaa_authentication_mlist: NotRequired[str]
    aaa_accounting: NotRequired[str]
    aaa_group_authorization: NotRequired[str]
    aaa_user_authorization: NotRequired[str]


class ShowCryptoIkev2ProfileResult(TypedDict):
    """IKEv2 profiles by name."""

    profiles: dict[ProfileName, Profile]


_AUTH = {
    "Local identity": "local_identity",
    "Remote identity": "remote_identity",
    "Local authentication method": "local_authentication_method",
    "Remote authentication method(s)": "remote_authentication_methods",
    "EAP options": "eap_options",
    "Keyring": "keyring",
    "Trustpoint(s)": "trustpoints",
}
_AAA = {
    "AAA AnyConnect EAP authentication mlist": (
        "aaa_anyconnect_eap_authentication_mlist"
    ),
    "AAA EAP authentication mlist": "aaa_eap_authentication_mlist",
    "AAA authentication mlist": "aaa_authentication_mlist",
    "AAA Accounting": "aaa_accounting",
    "AAA group authorization": "aaa_group_authorization",
    "AAA user authorization": "aaa_user_authorization",
}


def _settings(lines: Lines, labels: dict[str, str]) -> Profile:
    fields = {}
    for label, field in labels.items():
        if value := lines.value(rf"{re.escape(label)}\s*:\s*(.+)"):
            fields[field] = value
    return cast(Profile, fields)


def _criteria(lines: Lines) -> MatchCriteria:
    criteria = MatchCriteria()
    if value := lines.value(r"Fvrf:\s*(.+)"):
        criteria["fvrf"] = value
    if value := lines.value(r"Local address/interface:\s*(.+)"):
        if INTERFACE_NAME_RE.fullmatch(value):
            value = canonical_interface_name(value, os=OS.CISCO_IOSXE)
        criteria["local_address_interface"] = value
    if lines.take("Identities:"):
        addresses: dict[str, str] = {}
        while match := lines.take(rf"address\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})"):
            if match[1] in addresses:
                raise ValueError(f"Duplicate IKEv2 identity: {match[0]}")
            addresses[match[1]] = match[2]
        criteria["identity_addresses"] = addresses
    if value := lines.value(r"Certificate maps:\s*(.+)"):
        criteria["certificate_maps"] = value
    return criteria


def _timers(lines: Lines, profile: Profile) -> None:
    if (lifetime := lines.number(r"Lifetime:\s*(.+?)\s+seconds")) is not None:
        profile["lifetime_seconds"] = lifetime
    else:
        lines.take(rf"Lifetime:\s*{PLACEHOLDER}")
    if match := lines.take(
        rf"DPD:\s*interval ({NUMBER}), retry-interval ({NUMBER}), (.+)"
    ):
        dpd = Dpd()
        if match[1].isdecimal():
            dpd["interval"] = int(match[1])
        if match[2].isdecimal():
            dpd["retry_interval"] = int(match[2])
        if match[3].casefold() not in UNSET:
            dpd["mode"] = match[3]
        if dpd:
            profile["dpd"] = dpd
    else:
        lines.take(rf"DPD:\s*{PLACEHOLDER}")
    if value := lines.value(r"NAT-keepalive:\s*(.+)"):
        profile["nat_keepalive"] = value


def _profile(lines: Lines) -> Profile:
    profile = Profile()
    if value := lines.value(r"Shutdown\s*:\s*(.+)"):
        if value.lower() not in {"yes", "no"}:
            raise ValueError(f"Invalid Shutdown: {value}")
        profile["shutdown"] = value.lower() == "yes"
    if (count := lines.number(r"Ref Count:\s*(.+)")) is not None:
        profile["ref_count"] = count
    if lines.take("Match criteria:"):
        profile["match_criteria"] = _criteria(lines)
    profile.update(_settings(lines, _AUTH))
    _timers(lines, profile)
    if value := lines.value(r"Ivrf:\s*(.+)"):
        profile["ivrf"] = value
    if value := lines.value(r"Virtual-template:\s*(.+)"):
        profile["virtual_template"] = canonical_interface_name(value, os=OS.CISCO_IOSXE)
    if value := lines.value(r"mode auto:\s*(.+)"):
        profile["mode_auto"] = value
    profile.update(_settings(lines, _AAA))
    return profile


@register(
    OS.CISCO_IOSXE,
    r"show crypto ikev2 profile (?P<profile_name>[^\s|]+)",
    doc_template="show crypto ikev2 profile <profile-name>",
)
class ShowCryptoIkev2ProfileParser(
    BaseParser[ShowCryptoIkev2ProfileResult, "ShowCryptoIkev2ProfileResultWithNulls"]
):
    """Parse a named IKEv2 profile."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2ProfileResult:
        """Use the name in the profile heading, even without a command echo."""
        lines = Lines(command_body(output, r"show crypto ikev2 profile [^\s|]+"))
        header = lines.expect(r"IKEv2 profile:\s*(\S+)")
        profile = _profile(lines)
        lines.finish()
        if not profile:
            raise ValueError(f"No profile settings: {header[0]}")
        return ShowCryptoIkev2ProfileResult(profiles={header[1]: profile})
