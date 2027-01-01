"""Parse 'show hsrp' and 'show hsrp all' on NX-OS."""

import re
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hsrp_all import ShowHsrpAllResultWithNulls

GroupNumber = Annotated[str, SchemaDoc("HSRP group number.")]


class PreemptionDelay(TypedDict):
    """Schema for HSRP preemption delay values."""

    reload: NotRequired[int]
    minimum: NotRequired[int]
    sync: NotRequired[int]


class StandbyRouter(TypedDict):
    """Schema for HSRP standby router info."""

    address: str
    priority: NotRequired[int]
    expires_in_seconds: NotRequired[float]


class ActiveRouter(TypedDict):
    """Schema for HSRP active router info."""

    address: str
    priority: NotRequired[int]
    expires_in_seconds: NotRequired[float]


class HsrpGroupEntry(TypedDict):
    """Schema for a single HSRP group entry."""

    version: int
    address_family: str
    local_state: NotRequired[str]
    priority: NotRequired[int]
    configured_priority: NotRequired[int]
    preempt: NotRequired[bool]
    forwarding_threshold_lower: NotRequired[int]
    forwarding_threshold_upper: NotRequired[int]
    preemption_delay: NotRequired[PreemptionDelay]
    hellotime: NotRequired[int]
    holdtime: NotRequired[int]
    next_hello_seconds: NotRequired[float]
    virtual_ip: NotRequired[str]
    virtual_ip_type: NotRequired[str]
    secondary_virtual_ips: NotRequired[list[str]]
    active_router: NotRequired[ActiveRouter]
    standby_router: NotRequired[StandbyRouter]
    authentication_type: NotRequired[str]
    authentication_value: NotRequired[str]
    virtual_mac_address: NotRequired[str]
    virtual_mac_address_type: NotRequired[str]
    state_changes: NotRequired[int]
    last_state_change: NotRequired[str]
    ip_redundancy_name: NotRequired[str]
    ip_redundancy_name_type: NotRequired[str]


class HsrpAddressFamily(TypedDict):
    """Groups sharing one address family on an interface."""

    groups: dict[GroupNumber, HsrpGroupEntry]


class HsrpInterface(TypedDict):
    """HSRP groups on one interface."""

    address_families: dict[AddressFamily, HsrpAddressFamily]


class ShowHsrpAllResult(TypedDict):
    """Schema for 'show hsrp all' parsed output."""

    interfaces: dict[InterfaceName, HsrpInterface]


@register(OS.CISCO_NXOS, "show hsrp")
@register(OS.CISCO_NXOS, "show hsrp all")
class ShowHsrpAllParser(BaseParser[ShowHsrpAllResult, "ShowHsrpAllResultWithNulls"]):
    """Parser for 'show hsrp' and 'show hsrp all' on NX-OS.

    Parses operational HSRP state including group priorities, virtual IPs,
    active/standby routers, authentication, and timers.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    # Vlan100 - Group 100 (HSRP-V2) (IPv4)
    _HEADER_PATTERN = re.compile(
        r"^(?P<interface>\S+)\s+-\s+Group\s+(?P<group>\d+)\s+"
        r"\(HSRP-V(?P<version>\d+)\)\s+\((?P<af>\S+)\)"
    )

    # Local state is Active, priority 250 (Cfged 250), may preempt
    _STATE_PATTERN = re.compile(
        r"Local state is (?P<state>.+?),\s+priority\s+(?P<priority>\d+)\s+"
        r"\(Cfged\s+(?P<cfged_priority>\d+)\)"
        r"(?:,\s+(?P<preempt>may preempt|may not preempt|cannot preempt))?"
    )

    # Forwarding threshold(for vPC), lower: 1 upper: 250
    _THRESHOLD_PATTERN = re.compile(
        r"Forwarding threshold\(for vPC\),\s+lower:\s+(?P<lower>\d+)\s+"
        r"upper:\s+(?P<upper>\d+)"
    )

    # Preemption Delay (Seconds) Reload:120 Minimum:60 Sync:60
    _PREEMPTION_DELAY_PATTERN = re.compile(
        r"Preemption Delay \(Seconds\)\s+(?P<delays>.+)"
    )
    _DELAY_VALUE_PATTERN = re.compile(r"(?P<key>Reload|Minimum|Sync):(?P<value>\d+)")

    # Hellotime 3 sec, holdtime 10 sec
    _TIMER_PATTERN = re.compile(
        r"Hellotime\s+(?P<hello>\d+)\s+sec,\s+holdtime\s+(?P<hold>\d+)\s+sec"
    )
    _NEXT_HELLO = re.compile(r"Next hello sent in (\d+(?:\.\d+)?) sec\(s\)")

    # Virtual IP address is 192.168.100.1 (Cfged)
    _VIP_PATTERN = re.compile(r"Virtual IP address is (?P<vip>\S+)(?:\s+\((.+)\))?")

    # Secondary Virtual IP address is 192.168.100.193
    _SECONDARY_VIP_INLINE_PATTERN = re.compile(
        r"Secondary Virtual IP address is (?P<vip>\S+)"
    )

    # Active router is local
    # Active router is 172.17.1.2, priority 150 expires in 0.661000 sec(s)
    _ROUTER_PATTERN = re.compile(
        r"(?P<role>Active|Standby) router is (?P<address>\S+?)\s*"
        r"(?:,\s*priority\s+(?P<priority>\S+)(?:\s+expires in (?P<expiry>.+))?)?$"
    )

    # Authentication MD5, key-string "dr-hsrp"
    # Authentication MD5, key-chain HSRP-AUTH
    # Authentication text "cisco"
    _AUTH_PATTERN = re.compile(
        r"Authentication\s+(?P<type>\S+?)(?:,\s+(?P<method>key-string|key-chain)\s+"
        r'(?:"(?P<quoted_value>[^"]+)"|(?P<plain_value>\S+))|\s+"(?P<text_value>[^"]+)")'
    )

    # Virtual mac address is 0000.0c9f.f384 (Default MAC)
    _VMAC_PATTERN = re.compile(r"Virtual mac address is (?P<vmac>\S+)(?:\s+\((.+)\))?")

    # 2 state changes, last state change 1y27w
    _STATE_CHANGES_PATTERN = re.compile(
        r"(?P<changes>\d+) state changes?, last state change (?P<last>.+)"
    )

    # IP redundancy name is hsrp-Vlan100-100 (default)
    _REDUNDANCY_NAME_PATTERN = re.compile(
        r"IP redundancy name is (?P<name>\S+)(?:\s+\((.+)\))?"
    )

    @staticmethod
    def _is_secondary_vip(line: str) -> bool:
        """Recognize a standalone address within the secondary VIP list."""
        if IPV4_ADDRESS_RE.fullmatch(line):
            return True
        if ("::" in line or line.count(":") == 7) and re.fullmatch(
            r"[\da-fA-F]*:\S+", line
        ):
            try:
                IPv6Address(line)
            except ValueError as exc:
                raise ValueError(f"Invalid secondary VIP: {line}") from exc
            return True
        return False

    @classmethod
    def _new_entry(
        cls, match: re.Match[str], interfaces: dict[str, HsrpInterface]
    ) -> HsrpGroupEntry:
        """Add a group under its interface and address family."""
        name = canonical_interface_name(match["interface"], os=OS.CISCO_NXOS)
        interface = interfaces.setdefault(name, {"address_families": {}})
        family = interface["address_families"].setdefault(match["af"], {"groups": {}})
        entry = HsrpGroupEntry(
            version=int(match.group("version")),
            address_family=match.group("af"),
        )
        insert(family["groups"], match["group"], entry, match[0])
        return entry

    @classmethod
    def _parse_router(cls, match: re.Match[str]) -> ActiveRouter | StandbyRouter:
        """Parse an active or standby router match into a typed dict."""
        result: ActiveRouter = {"address": match.group("address")}
        if (priority := match["priority"]) and not placeholder(priority):
            if not priority.isdecimal():
                raise ValueError(f"Invalid HSRP priority: {match[0]}")
            result["priority"] = int(priority)
        if expiry := re.fullmatch(r"(\d+(?:\.\d+)?) sec\(s\)", match["expiry"] or ""):
            result["expires_in_seconds"] = float(expiry[1])
        return result

    @classmethod
    def _parse_preemption_delay(cls, delays_str: str) -> PreemptionDelay:
        """Parse preemption delay key-value pairs."""
        delay_values: PreemptionDelay = {}
        for dv_match in cls._DELAY_VALUE_PATTERN.finditer(delays_str):
            key = dv_match.group("key").lower()
            value = int(dv_match.group("value"))
            if key == "reload":
                delay_values["reload"] = value
            elif key == "minimum":
                delay_values["minimum"] = value
            elif key == "sync":
                delay_values["sync"] = value
        return delay_values

    @classmethod
    def _parse_authentication(cls, match: re.Match[str]) -> tuple[str, str]:
        """Parse authentication type and value from a match.

        Returns:
            Tuple of (auth_type, auth_value).
        """
        auth_type = match.group("type")
        if auth_type.lower() == "text":
            return "text", match.group("text_value")
        method = match.group("method")
        value = match.group("quoted_value") or match.group("plain_value")
        return f"{auth_type}, {method}", value

    @classmethod
    def _add_secondary_vip(cls, entry: HsrpGroupEntry, vip: str) -> None:
        """Add a secondary VIP to the entry, avoiding duplicates."""
        if "secondary_virtual_ips" not in entry:
            entry["secondary_virtual_ips"] = []
        if vip not in entry["secondary_virtual_ips"]:
            entry["secondary_virtual_ips"].append(vip)

    @classmethod
    def _parse_line(cls, stripped: str, entry: HsrpGroupEntry) -> bool:
        """Parse a single line and update the entry. Returns True if matched."""
        state_match = cls._STATE_PATTERN.search(stripped)
        if state_match:
            entry["local_state"] = state_match.group("state")
            entry["priority"] = int(state_match.group("priority"))
            entry["configured_priority"] = int(state_match.group("cfged_priority"))
            if preempt := state_match.group("preempt"):
                entry["preempt"] = preempt == "may preempt"
            return True

        threshold_match = cls._THRESHOLD_PATTERN.search(stripped)
        if threshold_match:
            entry["forwarding_threshold_lower"] = int(threshold_match.group("lower"))
            entry["forwarding_threshold_upper"] = int(threshold_match.group("upper"))
            return True

        preempt_match = cls._PREEMPTION_DELAY_PATTERN.search(stripped)
        if preempt_match:
            delay_values = cls._parse_preemption_delay(preempt_match.group("delays"))
            if delay_values:
                entry["preemption_delay"] = delay_values
            return True

        timer_match = cls._TIMER_PATTERN.search(stripped)
        if timer_match:
            entry["hellotime"] = int(timer_match.group("hello"))
            entry["holdtime"] = int(timer_match.group("hold"))
            return True

        if hello := cls._NEXT_HELLO.match(stripped):
            entry["next_hello_seconds"] = float(hello[1])
            return True

        return False

    @classmethod
    def _parse_vip_and_router_line(cls, stripped: str, entry: HsrpGroupEntry) -> bool:
        """Parse VIP and router lines. Returns True if matched."""
        sec_vip_match = cls._SECONDARY_VIP_INLINE_PATTERN.search(stripped)
        if sec_vip_match:
            cls._add_secondary_vip(entry, sec_vip_match.group("vip"))
            return True

        if "Secondary" not in stripped:
            vip_match = cls._VIP_PATTERN.search(stripped)
            if vip_match:
                entry["virtual_ip"] = vip_match.group("vip")
                if vip_match[2]:
                    entry["virtual_ip_type"] = vip_match[2]
                return True

        if router := cls._ROUTER_PATTERN.match(stripped):
            if router["role"] == "Active":
                entry["active_router"] = cls._parse_router(router)
            else:
                entry["standby_router"] = cls._parse_router(router)
            return True

        return False

    @classmethod
    def _parse_metadata_line(cls, stripped: str, entry: HsrpGroupEntry) -> bool:
        """Parse auth, MAC, state changes, and redundancy name.

        Returns True if matched.
        """
        auth_match = cls._AUTH_PATTERN.search(stripped)
        if auth_match:
            auth_type, auth_value = cls._parse_authentication(auth_match)
            entry["authentication_type"] = auth_type
            entry["authentication_value"] = auth_value
            return True

        vmac_match = cls._VMAC_PATTERN.search(stripped)
        if vmac_match:
            entry["virtual_mac_address"] = vmac_match.group("vmac")
            if vmac_match[2]:
                entry["virtual_mac_address_type"] = vmac_match[2]
            return True

        sc_match = cls._STATE_CHANGES_PATTERN.search(stripped)
        if sc_match:
            entry["state_changes"] = int(sc_match.group("changes"))
            entry["last_state_change"] = sc_match.group("last")
            return True

        rn_match = cls._REDUNDANCY_NAME_PATTERN.search(stripped)
        if rn_match:
            entry["ip_redundancy_name"] = rn_match.group("name")
            if rn_match[2]:
                entry["ip_redundancy_name_type"] = rn_match[2]
            return True

        return False

    @classmethod
    def _parse_entry_line(
        cls,
        stripped: str,
        entry: HsrpGroupEntry,
    ) -> bool:
        """An unrelated line does not end a secondary address list."""
        return (
            cls._parse_line(stripped, entry)
            or cls._parse_vip_and_router_line(stripped, entry)
            or cls._parse_metadata_line(stripped, entry)
        )

    @classmethod
    def parse(cls, output: str) -> ShowHsrpAllResult:
        """Parse detailed HSRP output on NX-OS.

        Args:
            output: Raw CLI output from command.

        Returns:
            HSRP groups keyed by interface, address family, and group number.

        Raises:
            ValueError: If no HSRP groups found in output.
        """
        interfaces: dict[str, HsrpInterface] = {}
        current_entry: HsrpGroupEntry | None = None
        in_secondary_vip_section = False

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            header_match = cls._HEADER_PATTERN.match(stripped)
            if header_match:
                in_secondary_vip_section = False
                current_entry = cls._new_entry(header_match, interfaces)
                continue
            if re.match(
                rf"{INTERFACE_NAME}\s+-\s+Group\s+(?:\d+\b|.*\(HSRP-)", stripped
            ):
                raise ValueError(f"Invalid HSRP group header: {stripped}")

            if current_entry is None:
                continue

            if stripped.startswith("Secondary VIP(s):"):
                in_secondary_vip_section = True
            elif in_secondary_vip_section and cls._is_secondary_vip(stripped):
                cls._add_secondary_vip(current_entry, stripped)
            elif cls._parse_entry_line(stripped, current_entry):
                in_secondary_vip_section = False

        if not interfaces:
            msg = "No HSRP groups found in output"
            raise ValueError(msg)

        return ShowHsrpAllResult(interfaces=interfaces)
