"""Parse IOS-XE NETCONF-YANG status and SSH settings."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_netconf_yang_status import (
        ShowNetconfYangStatusResultWithNulls,
    )


class SshSettings(TypedDict):
    """SSH port and algorithms in CLI order."""

    port: NotRequired[int]
    trustpoint: NotRequired[str]
    hostkey_algorithms: NotRequired[list[str]]
    encryption_algorithms: NotRequired[list[str]]
    mac_algorithms: NotRequired[list[str]]
    kex_algorithms: NotRequired[list[str]]


class ShowNetconfYangStatusResult(TypedDict):
    """NETCONF-YANG feature states and transport settings."""

    status: str
    candidate_datastore: NotRequired[str]
    side_effect_sync: NotRequired[str]
    turbocli: NotRequired[str]
    ssh: NotRequired[SshSettings]


_SETTING = re.compile(
    r"netconf-yang(?: (candidate-datastore|side-effect-sync|turbocli"
    r"|ssh trustpoint))?:\s+(.+)"
)
_ALGORITHMS = re.compile(
    r"netconf-yang ssh (hostkey|encryption|MAC|KEX) algorithms:\s*(.*)"
)


def _setting(line: str) -> tuple[str, str]:
    if match := _SETTING.fullmatch(line):
        return match[1] or "status", match[2]
    if match := re.fullmatch(r"netconf-yang ssh port:\s+(\d+)", line):
        return "port", match[1]
    if match := _ALGORITHMS.fullmatch(line):
        if re.fullmatch(r"[^,\s]+(?:,\s*[^,\s]+)*", match[2]):
            return match[1], re.sub(r",\s*", ",", match[2])
    raise ValueError(f"Invalid NETCONF-YANG setting: {line}")


def _lines(output: str) -> Iterator[str]:
    """Join wrapped algorithm names and lists without consuming the next setting."""
    pending = ""
    for raw in output.splitlines():
        line = raw.strip()
        if (
            pending
            and (
                pending.endswith((",", ":"))
                or line.startswith(",")
                or raw[:1].isspace()
            )
            and re.fullmatch(r"[^:\s#]+(?:\s+[^:\s#]+)*", line)
        ):
            pending += (" " if pending.endswith(":") else "") + line
            continue
        if pending:
            yield pending
            pending = ""
        if _ALGORITHMS.fullmatch(line):
            pending = line
        else:
            yield line
    if pending:
        yield pending


def _settings(output: str) -> dict[str, str]:
    settings: dict[str, str] = {}
    for line in _lines(output):
        if not line or re.fullmatch(r"(?:\S+#)?(?:show netconf-yang status)?", line):
            continue
        key, value = _setting(line)
        if key in settings:
            raise ValueError(f"Duplicate setting: {line}")
        settings[key] = value
    return settings


def _ssh(settings: dict[str, str]) -> SshSettings:
    ssh = SshSettings()
    if "port" in settings:
        ssh["port"] = int(settings["port"])
    if settings.get("ssh trustpoint", "None") != "None":
        ssh["trustpoint"] = settings["ssh trustpoint"]
    if "hostkey" in settings:
        ssh["hostkey_algorithms"] = settings["hostkey"].split(",")
    if "encryption" in settings:
        ssh["encryption_algorithms"] = settings["encryption"].split(",")
    if "MAC" in settings:
        ssh["mac_algorithms"] = settings["MAC"].split(",")
    if "KEX" in settings:
        ssh["kex_algorithms"] = settings["KEX"].split(",")
    return ssh


@register(OS.CISCO_IOSXE, "show netconf-yang status")
class ShowNetconfYangStatusParser(
    BaseParser[ShowNetconfYangStatusResult, "ShowNetconfYangStatusResultWithNulls"]
):
    """Parse NETCONF-YANG status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNetconfYangStatusResult:
        """Read settings in either CLI order."""
        settings = _settings(output)
        if "status" not in settings:
            raise ValueError("Missing NETCONF-YANG status")
        result = ShowNetconfYangStatusResult(status=settings["status"])
        if ssh := _ssh(settings):
            result["ssh"] = ssh
        if "candidate-datastore" in settings:
            result["candidate_datastore"] = settings["candidate-datastore"]
        if "side-effect-sync" in settings:
            result["side_effect_sync"] = settings["side-effect-sync"]
        if "turbocli" in settings:
            result["turbocli"] = settings["turbocli"]
        return result
