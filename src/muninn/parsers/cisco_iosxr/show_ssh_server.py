"""Parse Cisco IOS-XR `show ssh server`."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ssh_server import ShowSshServerResultWithNulls


class ShowSshServerResult(TypedDict, total=False):
    """Server settings, with algorithm lists in advertised order and VRF ACLs."""

    ssh_vrfs: list[str]
    netconf_vrfs: list[str]
    ssh_port: int
    netconf_port: int
    dscp: int
    ratelimit: int
    sessionlimit: int
    rekeytime: int
    server_rekeyvolume: int
    tcp_window_scale_factor: int
    max_authentication_limit: int
    hiba_version: int
    channel_timeout: int
    connection_timeout: int
    netconf_on_ssh_port: bool
    publickey: bool
    password: bool
    keyboard_interactive: bool
    certificate_based: bool
    backup_server: bool
    port_forwarding: bool
    openssh_hiba_enabled: bool
    punt_rx_ssh_pkts_to_netio: bool
    hostkey_algorithms: list[str]
    key_exchange_algorithms: list[str]
    encryption_algorithms: list[str]
    mac_algorithms: list[str]
    current_supported_versions: str
    host_trustpoint: str
    user_trustpoint: str
    certificate_username: str
    openssh_host_trustpoint: str
    openssh_user_trustpoint: str
    openssh_hiba_role: str


_FIELDS = {
    "SSH port": "ssh_port",
    "Netconf Port": "netconf_port",
    "DSCP": "dscp",
    "Ratelimit": "ratelimit",
    "Sessionlimit": "sessionlimit",
    "Rekeytime": "rekeytime",
    "Server rekeyvolume": "server_rekeyvolume",
    "TCP window scale factor": "tcp_window_scale_factor",
    "Max Authentication Limit": "max_authentication_limit",
    "HIBA version": "hiba_version",
    "Channel Timeout": "channel_timeout",
    "Connection Timeout": "connection_timeout",
    "Netconf on SSH-port": "netconf_on_ssh_port",
    "PublicKey": "publickey",
    "Password": "password",  # nosec B105 - authentication method name
    "Keyboard-Interactive": "keyboard_interactive",
    "Certificate Based": "certificate_based",
    "Backup Server": "backup_server",
    "Port Forwarding": "port_forwarding",
    "OpenSSH HIBA enabled": "openssh_hiba_enabled",
    "Punt Rx SSH pkts to NetIO": "punt_rx_ssh_pkts_to_netio",
    "Hostkey Algorithms": "hostkey_algorithms",
    "Key-Exchange Algorithms": "key_exchange_algorithms",
    "Encryption Algorithms": "encryption_algorithms",
    "Mac Algorithms": "mac_algorithms",
    "Current supported versions": "current_supported_versions",
    "Host Trustpoint": "host_trustpoint",
    "User Trustpoint": "user_trustpoint",
    "Certificate username": "certificate_username",
    "OpenSSH Host Trustpoint": "openssh_host_trustpoint",
    "OpenSSH User Trustpoint": "openssh_user_trustpoint",
    "OpenSSH HIBA role": "openssh_hiba_role",
}


@register(OS.CISCO_IOSXR, "show ssh server")
class ShowSshServerParser(
    BaseParser[ShowSshServerResult, "ShowSshServerResultWithNulls"]
):
    """Read show ssh server on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowSshServerResult:
        """Extract SSH server data from the command output."""
        settings: dict[str, object] = {}
        vrf_field = ""
        for line in output.splitlines():
            label, sep, value = line.partition(":=")
            label = label.strip()
            value = value.strip()
            if not sep:
                continue
            if label in ("SSH vrfs", "Netconf Vrfs"):
                vrf_field = label.lower().replace(" ", "_")
            elif label == "vrfname" and vrf_field:
                value = line.strip()
            else:
                vrf_field = ""
            if vrf_field:
                entries = cast(list[str], settings.setdefault(vrf_field, []))
                entries.extend(re.findall(r"vrfname:=.*?\)", value))
                continue
            key = _FIELDS.get(label)
            if not key or not value:
                continue
            settings[key] = _value(label, value)
        if not settings:
            msg = "No SSH server settings"
            raise ValueError(msg)
        return cast(ShowSshServerResult, settings)


def _value(label: str, value: str) -> object:
    """Convert fields by their declared type, preserving numeric trustpoint names."""
    if label.endswith("Algorithms"):
        return [item.strip() for item in value.split(",")]
    if label in {
        "Current supported versions",
        "Certificate username",
        "OpenSSH HIBA role",
    } or label.endswith("Trustpoint"):
        return value
    if label in {
        "Netconf on SSH-port",
        "PublicKey",
        "Password",
        "Keyboard-Interactive",
        "Certificate Based",
        "Backup Server",
        "Port Forwarding",
        "OpenSSH HIBA enabled",
        "Punt Rx SSH pkts to NetIO",
    }:
        # Some settings include an explanation after the boolean.
        token = value.split()[0].lower()
        if token in {"enabled", "yes", "true"}:
            return True
        if token in {"disabled", "no", "false"}:
            return False
        msg = f"Unknown SSH server flag for {label}"
        raise ValueError(msg)
    return int(value)
