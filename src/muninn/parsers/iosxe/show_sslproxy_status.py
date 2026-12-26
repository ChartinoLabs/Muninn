"""Parse IOS-XE show sslproxy status output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import properties
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sslproxy_status import (
        ShowSslproxyStatusResultWithNulls,
    )


class Configuration(TypedDict):
    """Proxy settings."""

    ca_cert_bundle: NotRequired[str]
    ca_tp_label: NotRequired[str]
    cert_lifetime: NotRequired[int]
    ec_key_type: NotRequired[str]
    rsa_key_modulus: NotRequired[int]
    cert_revocation: NotRequired[str]
    expired_cert: NotRequired[str]
    untrusted_cert: NotRequired[str]
    unknown_status: NotRequired[str]
    unsupported_protocol_ver: NotRequired[str]
    unsupported_cipher_suites: NotRequired[str]
    failure_mode_action: NotRequired[str]
    min_tls_ver: NotRequired[str]
    dual_side_optimization: NotRequired[bool]


class Status(TypedDict):
    """Proxy operational status."""

    ssl_proxy_operational_state: NotRequired[str]
    tcp_proxy_operational_state: NotRequired[str]
    clear_mode: NotRequired[bool]


class ShowSslproxyStatusResult(TypedDict):
    """Proxy configuration and status."""

    configuration: NotRequired[Configuration]
    status: NotRequired[Status]


@register(OS.CISCO_IOSXE, "show sslproxy status")
class ShowSslproxyStatusParser(
    BaseParser[ShowSslproxyStatusResult, "ShowSslproxyStatusResultWithNulls"]
):
    """Parse show sslproxy status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSslproxyStatusResult:
        """Read show sslproxy status output."""
        lines = Lines(output, cls.command)
        result = ShowSslproxyStatusResult()
        if lines.take("Configuration"):
            lines.expect("-+")
            config = cast(Configuration, properties(lines, Configuration))
            result["configuration"] = config
        if lines.take("Status"):
            lines.expect("-+")
            result["status"] = cast(Status, properties(lines, Status))
        lines.finish()
        if not result:
            raise ValueError("No proxy status or configuration")
        return result
