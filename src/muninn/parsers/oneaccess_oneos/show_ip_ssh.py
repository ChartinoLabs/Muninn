"""Parse OneAccess OneOS 'show ip ssh' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    insert,
    lines,
    present,
    read_fields,
    require,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_ip_ssh import ShowIpSshResultWithNulls


class Fingerprint(TypedDict):
    """Host key fingerprint."""

    algorithm: str
    bits: NotRequired[int]
    fingerprint: str
    comment: NotRequired[str]


class ShowIpSshResult(TypedDict):
    """SSH limits, public key information, and SCP status."""

    status: str
    authentication_timeout_seconds: NotRequired[int]
    retries: NotRequired[int]
    session_timeout_seconds: NotRequired[int]
    authentication_method: NotRequired[str]
    maximum_sessions: NotRequired[int]
    maximum_channels_per_session: NotRequired[int]
    authorized_public_keys: NotRequired[list[str]]
    key_fingerprint: NotRequired[Fingerprint]
    scp_server: NotRequired[str]


_SSH = {
    r"Authentication timeout (\S+) secs, retries (\S+)": (
        "authentication_timeout_seconds",
        "retries",
    ),
    r"Session timeout (\S+) secs": ("session_timeout_seconds",),
    r"Authentication [mM]ethod:? (.+)": ("authentication_method",),
    r"Maximum number of sessions (\S+)": ("maximum_sessions",),
    r"Maximum number of channels per session (\S+)": ("maximum_channels_per_session",),
    r"SCP server (.+)": ("scp_server",),
}
_NUMBERS = {
    k: int
    for keys in _SSH.values()
    for k in keys
    if k not in ("authentication_method", "scp_server")
}


def _key(row: str) -> Fingerprint:
    if m := re.fullmatch(rf"(\S+) ({COUNT}) (\S+)", row):
        entry = Fingerprint(algorithm=m[1], fingerprint=m[3])
        bits = m[2]
    else:
        m = require(rf"({COUNT}) (\S+) (.+) \((\S+)\)", row)
        entry = Fingerprint(algorithm=m[4], fingerprint=m[2], comment=m[3])
        bits = m[1]
    if present(bits):
        entry["bits"] = int(bits)
    return entry


@register(OS.ONEACCESS_ONEOS, "show ip ssh")
class ShowIpSshParser(BaseParser[ShowIpSshResult, "ShowIpSshResultWithNulls"]):
    """Parse 'show ip ssh'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpSshResult:
        """Read SSH limits, public key information, and SCP status."""
        rows = lines(output, cls.command)
        status = require(r"SSH (.+)", rows.pop(0))[1]
        result: dict = {"status": status}
        while rows:
            row = rows.pop(0)
            if row == "Authorized public keys:" and rows and rows[0] == "none":
                rows.pop(0)
                insert(result, "authorized_public_keys", [], row)
            elif row == "Key fingerprint:" and rows:
                insert(result, "key_fingerprint", _key(rows.pop(0)), row)
            else:
                read_fields(result, row, _SSH, _NUMBERS)
        return cast(ShowIpSshResult, result)
