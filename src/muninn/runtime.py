"""Runtime object that owns configuration, registry, and parser execution."""

from __future__ import annotations

import functools
import importlib
import logging
import pkgutil
import re
import sys
import threading
from importlib.machinery import ModuleSpec
from importlib.util import module_from_spec
from pathlib import Path
from types import ModuleType
from typing import Any, Protocol, cast
from uuid import NAMESPACE_URL, uuid5

from muninn.config import Configuration, ExecutionMode
from muninn.exceptions import (
    CommandRejectedError,
    EmptyOutputError,
    FeatureNotEnabledError,
    MuninnError,
    ParseError,
    ParserNotFoundError,
)
from muninn.nulls import fill_nulls
from muninn.os import OS, OperatingSystem, resolve_os
from muninn.parser import BaseParser, run_parser
from muninn.registry import (
    ParserCandidate,
    ParserSource,
    Registration,
    RuntimeRegistry,
    _build_command_spec,
)

logger = logging.getLogger(__name__)


# Only whole, recognized table headings count as empty. In particular a
# sensor row remains useful even if the fan and supply tables below are empty.
_CATALYST_HEADERS = {
    "show controllers ethernet-controller": r"Transmit\s+\S+\s+Receive"
    r"(?:\s+LAST UPDATE \d+ msecs AGO)?",
    "show switch": r"(?:(?:Switch|Chassis)/Stack Mac Address : [^\n]*\n\s*)?"
    r"(?:Mac persistency wait time: [^\n]*\n\s*)?(?:H/W\s+Current\s+)?"
    r"Switch#\s+Role\s+Mac Address\s+Priority\s+Version\s+State",
    "show module": r"(?:Chassis Type: \S+\s+)?"
    r"(?:Mod\s+Ports\s+Card Type\s+Model\s+Serial No\."
    r"|Switch\s+Ports\s+Model\s+Serial No\.\s+MAC address\s+Hw Ver\.\s+Sw Ver\.)",
    "show environment all": r"(?:show environment all"
    r"|Sensor List:\s+Environmental Monitoring"
    r"|Sensor\s+Location\s+State\s+Reading(?:\s+Range\(min-max\))?"
    r"|Switch\s+FAN\s+Speed\s+State(?:\s+Airflow direction)?"
    r"|SW\s+PID\s+Serial#\s+Status\s+Sys Pwr\s+PoE Pwr\s+Watts)",
    "show stackwise-virtual": r"(?:Stackwise Virtual Configuration:"
    r"|Switch\s+Stackwise Virtual Link\s+Ports)",
    "show platform software audit summary": r"(?:=+\s+)?AUDIT LOG ON "
    r"(?:ACTIVE|STANDBY|chassis \d+ route-processor \d+)",
    "show power inline": r"(?:Module\s+Available\s+Used\s+Remaining(?:\s+\(Watts\)){3}"
    r"|Interface\s+Admin\s+Oper\s+Power\s+Device\s+Class"
    r"(?:\s+Max)?(?:\s+\(Watts\))?)",
}


def _empty_catalyst_table(command: str, text: str) -> bool:
    """Allow repeated headings and separator lines, but never discard data."""
    if command.startswith("show controllers ethernet-controller "):
        command = "show controllers ethernet-controller"
    header = _CATALYST_HEADERS.get(command)
    # Header-only replies are short; a long reply has data and isn't matched.
    if not header or len(text) > 4000:
        return False
    if re.fullmatch(
        r"(?i)(?:%\s*)?(?:stackwise[ -]virtual|power inline) "
        r"(?:is )?not (?:active|running)\.?",
        text,
    ):
        return True
    return bool(re.fullmatch(rf"(?:{header})(?:\s+(?:[-+]+|{header}))*", text))


_EMPTY_INSTALL = (
    r"(?:(?:[\w.-]+[#>]\s*)?show install {kind}\s+)?"
    r"\[\s*Switch(?:\s+\d+)+\s*\]\s+{kind} Package\(s\) Information:\s+"
    r"State \(St\): I - Inactive, U - Activated & Uncommitted,\s+"
    r"C - Activated & Committed, D - Deactivated & Uncommitted\s+"
    r"-+\s+Type\s+St\s+Filename/Version\s+-+\s+No {kind} Packages"
    r"(?:\s+[\w.-]+[#>])?"
)


_IOSXE_EMPTY_HEADERS = {
    "show ipv6 mfib": (
        r"(?:(?:\S+[#>]\s*)?sh(?:ow)? ipv6 mfib[^\n]*\n\s*)?"
        r"Group [\da-fA-F.]*:[\da-fA-F:.]+ not found(?:\s+\S+[#>])?"
    ),
    "show install inactive": _EMPTY_INSTALL.format(kind="Inactive"),
    "show install uncommitted": _EMPTY_INSTALL.format(kind="Uncommitted"),
    "show ip ospf segment-routing protected-adjacencies": (
        r"(?:(?:\S+[#>]\s*)?sh(?:ow)? ip ospf "
        r"segment-routing protected-adjacencies\s+)?"
        r"OSPF Router with ID \((?:\d+\.){3}\d+\) \(Process ID \d+\)(?:\s+\S+[#>])?"
    ),
    "show ip ospf segment-routing sid-database": (
        r"(?:(?:\S+[#>]\s*)?sh(?:ow)? ip ospf segment-routing sid-database\s+)?"
        r"OSPF Router with ID \((?:\d+\.){3}\d+\) \(Process ID \d+\)(?:\s+\S+[#>])?"
    ),
    "show crypto isakmp sa": r"(?:IPv[46] Crypto ISAKMP SA\s*(?:"
    r"dst\s+src\s+state\s+conn-id\s+status\s*)?)+",
    "show crypto isakmp sa detail": r"(?:Codes: C - IKE configuration mode,[^\n]*\n"
    r"(?:[ \t]+\w+ - [^\n]*\n)+)?(?:IPv[46] Crypto ISAKMP SA\s*(?:"
    r"C-id\s+Local\s+Remote\s+I-VRF\s+Status\s+Encr\s+Hash\s+Auth\s+DH\s+"
    r"Lifetime\s+Cap\.\s*)?)+",
    "show crypto isakmp key": r"Keyring\s+Hostname/Address\s+Preshared Key",
    "show crypto gdoi rekey sa": r"dst\s+src\s+conn-id\s+status",
    "show crypto gdoi ipsec sa": r"(?:SA created for group \S+:\s*(?:\S+\d:\s*)?)+",
    "show crypto gdoi gm pubkey": r"(?:GDOI Group:\s*\S+\s*)+",
    "show crypto gdoi gm acl": r"(?:Group Name\s*:\s*\S+\s*"
    r"(?:ACL (?:Downloaded From KS \S+|Configured Locally):\s*)*)+",
    "show policy-map control-plane": r"Control Plane(?:\s+Service-policy input: \S+)?",
    "show policy-map interface": r"\S+\d(?:\s+Service-policy output: \S+)?",
    "show vlan private-vlan": r"Primary\s+Secondary\s+Type\s+Ports(?:\s+-+){4}",
    "show storm-control": r"(?:Key: U - Unicast[^\n]*\n\s*)?Interface\s+Filter State"
    r"\s+Upper\s+Lower\s+Current\s+Action\s+Type(?:\s+-+){7}",
    "show endpoint-tracker tracker-group": r"Tracker Name\s+Element trackers name"
    r"\s+(?:Address Family\s+)?Status\s+RTT in msec\s+Probe ID",
    "show endpoint-tracker static-route": r"Tracker Name\s+Status"
    r"\s+RTT in msec\s+Probe ID",
    "show power inline priority": r"Interface\s+Admin\s+Oper\s+Admin(?:\s+Oper)?"
    r"\s+State\s+State\s+Priority(?:\s+Priority)?(?:\s+-+){4,5}",
    "show ip verify source": r"Interface\s+Filter-type\s+Filter-mode\s+IP-address"
    r"\s+Mac-address\s+Vlan(?:\s+EFP ID)?(?:\s+-+){6,7}",
    "show memory": r"Head\s+Total\(b\)\s+Used\(b\)\s+Free\(b\)"
    r"\s+Lowest\(b\)\s+Largest\(b\)",
    "show users": r"Line\s+User\s+Host\(s\)\s+Idle\s+Location"
    r"(?:\s+Interface\s+User\s+Mode\s+Idle\s+Peer Address)?",
}


def _empty_feature_table(command: str, text: str) -> bool:
    """Recognize only whole, command-specific empty replies."""
    if command.startswith("show policy-map interface "):
        command = "show policy-map interface"
    elif command.startswith("show crypto gdoi gm acl "):
        command = "show crypto gdoi gm acl"
    elif command.startswith("show ipv6 mfib ") and command != "show ipv6 mfib summary":
        command = "show ipv6 mfib"
    header = _IOSXE_EMPTY_HEADERS.get(command)
    return bool(header and re.fullmatch(header, text, re.IGNORECASE))


# These tables have multi-line legends and headings. Match each complete line
# so a single counter, status setting or unfamiliar row prevents an empty result.
_SECURITY_HEADERS = {
    "show macsec summary": r"Interface\s+Transmit SC\s+Receive SC"
    r"|MACsec Capable Interface\s+Extension\s+Installed Rx SC"
    r"|MACsec Enabled Interface\s+Receive SC\s+VLAN",
    "show macsec status interface": r"Capabilities:|(?:Transmit|Receive) S[AC]:",
    "show macsec statistics interface": r"MACsec Statistics for \S+"
    r"|(?:SecY|(?:Un)?Controlled Port|(?:Transmit|Receive) S[AC]) Counters"
    r"(?: \(.*\))?",
    "show mka sessions": r"Interface\s+Local-TxSCI\s+Policy-Name\s+"
    r"Inherited\s+Key-Server"
    r"|Port-ID\s+Peer-RxSCI\s+MACsec-Peers\s+Status\s+CKN",
    "show mka sessions detail": r"MKA Detailed Status for MKA Session",
    "show mka policy": r"MKA Policy (?:defaults\s*:|Summary\.*)"
    r"|Codes\s*: CO - .*|SAKR OLPL - .*|DP - Delay Protect, .*"
    r"|Policy\s+KS\s+DP\s+CO\s+SAKR\s+ICVIND\s+Cipher\s+Interfaces"
    r"|Name\s+Prio\s+OLPL\s+Suite\(s\)\s+Applied",
    "show mka statistics": r"MKA (?:Global Statistics|Session Totals|"
    r"Error Counter Totals)"
    r"|(?:CA|SA|MKPDU) Statistics|(?:Session|SAK|CA|MACsec|MKPDU|SAK USE) Failures",
    "show stackwise-virtual bandwidth": r"Switch\s+Bandwidth",
    "show stackwise-virtual neighbors": r"Stackwise Virtual Link\(SVL\) "
    r"Neighbors Information:"
    r"|Switch\s+SVL\s+Local Port\s+Remote Port",
    "show stackwise-virtual link": r"Stackwise Virtual Link\(SVL\) Information:"
    r"|Flags:|(?:Link|Protocol) Status|U-Up\s+D-Down|S-Suspended\s+P-.*"
    r"|Switch\s+SVL\s+Ports\s+Link-Status\s+Protocol-Status",
    "show stackwise-virtual dual-active-detection": r"Dual-Active-Detection "
    r"Configuration:"
    r"|Switch\s+Dad port\s+Status",
    "show stackwise-virtual dual-active-detection pagp": r"Channel group \d+"
    r"|Dual-Active(?:\s+Partner){3}|Port\s+Detect Capable\s+Name\s+Port\s+Version",
}


def _empty_security_table(command: str, text: str) -> bool:
    """Recognize inactive features and empty MACsec, MKA and SVL tables."""
    if re.fullmatch(r"show macsec (?:statistics|status) interface \S+", command):
        command = command.rsplit(" ", 1)[0]
    elif re.fullmatch(r"show mka sessions?(?: interface \S.*)? details?", command):
        command = "show mka sessions detail"
    header = _SECURITY_HEADERS.get(command)
    if not header or len(text) > 4000:
        return False
    if re.fullmatch(
        r"(?:%\s*)?(?:stackwise[ -]virtual|macsec|mka) (?:is )?"
        r"not (?:active|running)\.?",
        text,
        re.I,
    ):
        return True
    lines = [line.strip() for line in text.splitlines() if line.strip(" \t-=")]
    return bool(lines) and all(re.fullmatch(header, line, re.I) for line in lines)


_ACI_LLDP = (
    r"Capability codes:|\([RBW]\) .*|Device ID Local Intf Hold-time Capability Port ID"
    r"|Total entries displayed: 0"
)
_ACI_IP_VRF = r'IP Interface Status for VRF "[^"]+"(?:\(\d+\))?'
_ACI_HEADERS = {
    "show vlan": r"VLAN Name Status Ports|VLAN Type Vlan-mode",
    "show vpc": r"Legend:|\(\*\) - local vPC is down, forwarding via vPC peer-link"
    r"|vPC (?:Peer-link )?status|id Port Status (?:Consistency Reason )?Active vlans",
    "show module": r"(?:Mod|Lem|LFM|Xbar) (?:Ports Module-Type Model Status|Sw Hw"
    r"|MAC-Address\(es\) Serial-Num|Online Diag Status)",
    "show lldp neighbors": _ACI_LLDP,
    "show lldp neighbors detail": _ACI_LLDP,
    "show interface status": r"Port Name Status Vlan Duplex Speed Type"
    r"|Interface Name Status Reason",
    "show interface brief": r"Port VRF Status IP Address Speed MTU"
    r"|(?:Ethernet|Port-channel) VLAN Type Mode Status Reason Speed (?:Port|Protocol)"
    r"|Interface(?: Ch #| Status Description| Secondary VLAN\(Type\) Status Reason"
    r"| Status IP Address Encap type MTU)?",
    "show interface switchport": r"Name: \S+",
    "show ip interface brief": _ACI_IP_VRF
    + r"|Interface (?:IP )?Address Interface Status",
    "show ip interface mgmt0": _ACI_IP_VRF,
    "show vrf detail": r"VRF-Name VRF-ID State Reason",
    "show vrf all detail": r"VRF-Name VRF-ID State Reason",
    "show environment": r"(?:Fan|Power Supply|Power Usage Summary|Clock|Temperature):"
    r"|Fan Model Hw (?:Direction )?Status|Power Actual Total|Actual Power"
    r"|Supply Model Output Capacity Status|Module Model Draw Allocated Status"
    r"|\(Watts ?\) \(Watts ?\)|Module Sensor MajorThresh MinorThres CurTemp Status"
    r"|\(Celsius\) \(Celsius\) \(Celsius\)",
    "show version": r"Software|Hardware|plugin",
    "show inventory": r'NAME: "[^"]+", DESCR: "[^"]*"',
}


_ISE_APPLICATION = r"Cisco Identity Services Engine(?: Patch)?|Version ?:"
_ISE_HEADERS = {
    "show application status ise": r"ISE PROCESS NAME STATE PROCESS ID",
    "show application version ise": _ISE_APPLICATION,
    "show version": _ISE_APPLICATION + r"|Version information of installed applications"
    r"|Cisco Application Deployment Engine OS Release:|ADE-OS Build Version:",
    "show ip route": r"Destination Gateway Iface",
    "show inventory": r"inventory|" + _ACI_HEADERS["show inventory"],
    "show udi": r"(?:SPID|VPID|Serial) ?:",
    "show ports": r"ports|process ?:(?: \d+/.+)?|(?:tcp|udp):",
    "show ntp": r"Configured NTP Servers:|MS Name/IP address Stratum Poll Reach"
    r" LastRx Last sample|210 Number of sources = 0",
    "show interface": r"GigabitEthernet ?[\d.]+|[\w.-]+:",
    "show cdp neighbors": r"CDP Neighbor:(?: \S+)?",
    "show backup history": r"Backup history:?",
}


def _empty_table(headers: dict[str, str], command: str, text: str) -> bool:
    """Accept only known headings, even for multi-section output."""
    header = headers.get(command.lower())
    if not header:
        return False
    lines = [
        " ".join(line.split()) for line in text.splitlines() if line.strip(" \t-=")
    ]
    return bool(lines) and all(re.fullmatch(header, line, re.I) for line in lines)


_XR_MACSEC_HEADER = re.compile(
    r"(?:% ?)?(?:(?:MACsec(?: MKA)?|MKA)(?: process)? (?:is )?)?"
    r"not (?:active|running)\.?|NODE: \S+"
    r"|Interface(?:-Name)? Status Cipher[ -]Suite KeyChain(?: PSK/EAP(?: CKN)?)?"
    r"|Interface(?:-Name)? Local-TxSCI # ?Peers Status Key-Server(?: PSK/EAP(?: CKN)?)?"
    r"|(?:PSK/EAP )?CKN|Total Number of Policies ?= ?0"
    r"|Policy Cipher Key-Svr Window Conf(?: Delay)?"
    r"|name Suite Priority Size Offset(?: Protection)?"
    r"|MKA Statistics for (?:Session on )?interface \(\S+\)"
    r"|(?:MKA|IOX) Global Statistics|MKA (?:Session Totals|Error Counter Totals)"
    r"|(?:CA |MKA )?(?:Session|CA|SA|SAK|PPK|MKPDU|MACsec|IDB) (?:Statistics|Failures)"
    r"|(?:Interface|SC|(?:Rx|Tx)S[AC]) Stat(?:istic)?s"
    r"|(?:RxSC|[RT]xSA) \d+:(?: \S+)?",
    re.I,
)


def _empty_xr_macsec(command: str, text: str) -> bool:
    """Match whole XR MACsec headings, leaving explicit session totals intact."""
    if not command.lower().startswith("show macsec "):
        return False
    lines = [
        " ".join(line.split()) for line in text.splitlines() if line.strip(" \t=-")
    ]
    if lines and re.fullmatch(r"\w{3} \w{3} \d+ [\d:.]+ \S+", lines[0]):
        lines.pop(0)
    return bool(lines) and all(_XR_MACSEC_HEADER.fullmatch(line) for line in lines)


def _empty_iosxe_table(command: str, text: str) -> bool:
    """Check replies whose meaning depends on the IOS-XE command."""
    command = " ".join(command.lower().split())
    if (
        _empty_catalyst_table(command, text)
        or _empty_feature_table(command, text)
        or _empty_security_table(command, text)
    ):
        return True
    # Other CDP commands can return a structured disabled state.
    if command == "show cdp interface":
        return text == "% CDP is not enabled"
    if command in {"show isis neighbors", "show isis database"}:
        return bool(
            re.fullmatch(
                r"(?i)(?:%\s*)?(?:IS-?IS (?:is )?)?not (?:active|running)\.?", text
            )
        )
    if re.fullmatch(r"show bgp vpnv6 unicast vrf [^\s*]+ summary", command):
        return text == "% Unknown VRF" or bool(
            re.fullmatch(
                r"(?:% )?BGP (?:is )?not (?:active|running)\.?"
                r"|(?:BGP router identifier [\s\S]*\n)?Neighbor\s+V\s+AS\s+MsgRcvd\s+"
                r"MsgSent\s+TblVer\s+InQ\s+OutQ\s+Up/Down\s+State/PfxRcd",
                text,
            )
        )
    if command == "show ip bgp" and re.fullmatch(
        r"(?:BGP table version [\s\S]*\n\s*)?Network\s+Next Hop\s+"
        r"Metric\s+LocPrf\s+Weight\s+Path",
        text,
    ):
        return True
    return command in {
        "show ip bgp",
        "show bgp all",
        "show ip bgp all",
        "show bgp all detail",
        "show ip bgp all detail",
    } and bool(re.fullmatch(r"(?:% )?BGP (?:is )?not (?:active|running)\.?", text))


# Whole replies that mean there is nothing to report, usually because a feature is
# not configured. IOS-XR prints a timestamp before every reply, even an empty one.
_MAX_EMPTY_REPLY = 1500

_NO_MULTICAST_ROUTES = (
    r"(?:IP Multicast Forwarding is not enabled\.\s+)?"
    r"IP Multicast Routing Table\s+Flags:[\s\S]*?\n Interface state: [^\n]+"
    r"(?:\s+IP Multicast Forwarding is not enabled\.)?"
)
_NO_IGMP_GROUPS = r"Flags: L - Local, U - User[^\n]*(?:\n[ \t]+\w+ - [^\n]+)+"
_NO_ISIS_NEIGHBORS = (
    r"(?:(?:Tag \S+:\s+)?System Id\s+Type\s+Interface\s+IP Address\s+"
    r"State\s+Holdtime\s+Circuit Id\s*)+"
)
_NO_EIGRP_NEIGHBORS = (
    r"(?:EIGRP-IPv[46] (?:VR\(\S+\) Address-Family )?Neighbors for AS\(\d+\)"
    r"(?: VRF\(\S+\))?[ \t\r]*(?:\n\s*|$)"
    # Requiring the line breaks keeps one heading from matching several ways.
    r"(?:H[ \t]+Address[^\n]+\n[ \t]*\(sec\)[^\n]+Cnt Num[ \t\r]*(?:\n\s*|$))?)+"
)
_NO_ROUTE = r"(?:Routing Table: \S+\s+)?% (?:Network|Subnet) not in table"

_EMPTY_VRRP_BRIEF = (
    r"(?:(?:[\w.-]+[#>]\s*)?show vrrp (?:brief(?: all)?|interface [^\n]+ brief)\s+)?"
    r"Interface\s+Grp\s+"
    r"(?:A-F\s+Pri\s+Time\s+Own\s+Pre\s+State\s+Master addr/Group addr"
    r"|Pri\s+Time\s+Own\s+Pre\s+State\s+Master addr\s+Group addr)"
    r"(?:\s+[\w.-]+[#>])?"
)
_EMPTY_L2TRANSPORT_VC = (
    r"(?:(?:[\w.-]+[#>]\s*)?show mpls l2transport vc\s+)?"
    r"Local intf\s+Local circuit\s+Dest address\s+VC ID\s+Status(?:\s+-+){5}"
    r"(?:\s+[\w.-]+[#>])?"
)

_NOTHING_TO_REPORT = {
    OS.ONEACCESS_ONEOS: re.compile(
        r"(?:[^\s#>]*[#>]\s*show (?:isdn active|transceiver equipment)\s+)?"
        r"(?:(?:-+\s*)?ISDN ACTIVE CALLS\s+-+\s+"
        r"App\.\s+Call\s+Calling\s+Called\s+Call\s+Port\s+BChan\s+Call-ref\s+call-id\s+"
        r"Type\s+Number\s+Number\s+Duration\s+-+\s+no isdn active calls\.\.\.\s+-+"
        r"|No SFP module present|SFP \d+/\d+:\s+No Inventory data available)"
        r"(?:\s+[^\s#>]*[#>])?"
    ),
    OS.ALCATEL_AOS: re.compile(
        r"(?:(?:\S+[ \t]+->|[^\s#>]*[>#])[ \t]*show port-security\s+)?"
        r"No Port Security is configured in the system\."
        r"(?:\s+(?:\S+[ \t]+->|[^\s#>]*[>#]))?"
    ),
    OS.ARISTA_EOS: re.compile(
        r"% There seem to be no power supplies connected\."
        r"|Flags\s+-+(?:[ \t]+-+)*[ \t]*\n(?:[ \t]+\S - [^\n]*\n)+"
        r"(?:[ \t]*E - Inactive\.[^\n]*\n)?\s*"
        r"Number of channels in use:\s*0\s+Number of aggregators:\s*0\s+"
        r"Port-Channel\s+Protocol\s+Ports(?:\s+-+){3}"
    ),
    OS.BROCADE_NETIRON: re.compile(
        r"(?:(?:[^\s#>]*[#>]\s*)?show media ethernet \d+/\d+\s+)?"
        r"Type\s*:\s*N/A\s+Vendor:\s*N/A,\s*Version:\s*Unknown\s+"
        r"Part#\s*:\s*Unknown,\s*Serial#:\s*Unknown(?:\s+[^\s#>]*[#>])?",
        re.I,
    ),
    OS.HUAWEI_VRP: re.compile(
        r"(?:<[^<>\n]+>\s*)?(?:display eth-trunk\s+)?"
        r"Info: No valid trunk in the system\.(?:\s*<[^<>\n]+>)?",
        re.I,
    ),
    OS.CISCO_ASA: re.compile(
        r"(?:(?:\S+[>#]\s*)?show crypto ikev2 sa\s+)?"
        r"There are no IKEv2 SAs(?:\s+\S+[>#])?",
        re.I,
    ),
    OS.JUNIPER_JUNOS: re.compile(
        r"(?:\{[^{}]+\}\s+)?(?:(?:\S+[>#]\s*)?show chassis alarms\s+)?"
        r"No alarms currently active(?:\s+\{[^{}]+\})?(?:\s+\S+[>#])?"
        r"|(?:\{(?:master|primary)(?::\S+)?\}\s+)?"
        r"(?:(?:\S+>\s*)?(?:show log|file list) \S+\s+)?"
        r"(?:\{(?:master|primary)(?::\S+)?\}|/\S+: No such file or directory)"
        r"(?:\s+\{(?:master|primary)(?::\S+)?\})?(?:\s+\S+@\S+>)?",
        re.I,
    ),
    OS.CISCO_ACI: re.compile(r"(?:%\s*)?(?:[\w -]+ )?not (?:active|running)\.?", re.I),
    OS.CISCO_NXOS: re.compile(
        r"(?:%\s*)?(?:[\w -]+ )?not (?:active|running)\.?"
        r"|Note: No SPAN configuration is present in the system for session \d+"
        r"|Note: There are no sessions configured"
        r"|ERROR: Peer-link not present"
        r"|Note:\s+-+::Going through port database\. Please be patient\.::-+"
        r"|(?:Units for Config:[^\n]*\n\s*Allowed, Dropped & Total:[^\n]*\n\s*)?"
        r"(?:(?:Module:\s*\S+\s+)?R-L Class\s+Config\s+Allowed\s+Dropped\s+Total"
        r"(?:\s+[-+]+)?\s*)+"
        r"|(?:No power info,[^\n]*\n\s*)?(?:Fan:\s+-+\s+Fan\s+Model\s+Hw\s+"
        r"(?:Direction\s+)?Status\s+-+\s*)?Temperature:\s+-+\s+Module\s+Sensor\s+"
        r"MajorThresh\s+MinorThres\s+CurTemp\s+Status(?:\s+\(Celsius\)){3}\s+-+"
        r"|(?:(?:\S*[#>]\s*)?show ip static-route multicast vrf all\s+)?"
        r'(?:Mstatic-route for VRF "[^"\n]+"\(\d+\)\s+'
        r"IPv4 Multicast Static Routes:\s*)+(?:Process finished with exit code 0)?"
        r"(?:\s+\S*[#>])?"
        r"|(?:(?:\S*[#>]\s*)?show incompatibility nxos [^\s|]+\s+)?"
        r"Checking incompatible configuration\(s\):\s+-+\s+"
        r"No incompatible configurations\s+Checking dynamic incompatibilities:"
        r"\s+-+\s+No incompatible configurations(?:\s+\S*[#>])?"
        r"|Facility\s+Default Severity\s+Current Session Severity(?:\s+-[- ]*)?"
        r"|OurAddr\s+NeighAddr\s+LD/RD\s+RH/RS\s+Holdown\(mult\)"
        r"\s+State\s+Int\s+Vrf\s+Type(?:\s+BSID)?",
        re.IGNORECASE,
    ),
    OS.CISCO_IOS: re.compile(
        r"Interface\s+IP-Address\s+VRF\s+Protocol"
        rf"|{_EMPTY_VRRP_BRIEF}|{_EMPTY_L2TRANSPORT_VC}"
        r"|no spanning tree info available for \S+"
        r"|(?:(?:\S+[#>]\s*)?show alignment\s+)?No alignment data recorded\s+"
        r"No spurious memory references have been recorded\.?(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>] ?)?show cts credentials\s+)?"
        r"No CTS credentials exist\.(?:\s+\S+[#>])?"
        rf"|{_NO_ISIS_NEIGHBORS}|{_NO_EIGRP_NEIGHBORS}|{_NO_MULTICAST_ROUTES}|{_NO_ROUTE}"
        r"|(?:%\s*)?not (?:active|running)\.?"
        r"|port-security feature is not supported on this interface \S+"
        r"|(?:%\s*)?(?:VTP|spanning[ -]tree|port-security|EtherChannel) "
        r"(?:is )?not (?:active|running|enabled|configured)\.?"
        r"|(?:Interface\s+VTP Status"
        r"|Port\s+Name\s+Status\s+Vlan\s+Duplex\s+Speed\s+Type"
        r"|ErrDisable Reason\s+(?:Detection\s+Mode|Timer Status|Flaps\s+Time \(sec\))"
        r"|(?:Vlan|Instance|Interface)\s+Role\s+Sts\s+Cost\s+Prio\.Nbr\s+Type"
        r"|Name\s+Interface\s+Inconsistency|VLAN\s+Name\s+Status\s+Ports"
        r"|Name\s+Blocking\s+Listening\s+Learning\s+Forwarding\s+STP Active"
        r"|(?:Flags:[^\n]*\n(?:[ \t][^\n]*\n|\n)*)?"
        r"Group\s+Port-channel\s+Protocol\s+Ports)(?:\s+[-+ ]+)?"
        r"|Name:\s+\S+|(?:VLAN|MST)\d+"
        r"|VTP statistics:|Mac Entries for Vlan \d+:(?:\s+-+)?"
        r"|% No conditions found"
        r"|(?:IP routing table name is [^\n]+\n\s*)?"
        r"(?:IP routing table maximum-paths is \d+\s+)?"
        r"Route Source\s+Networks\s+Subnets\s+Replicates\s+Overhead\s+Memory \(bytes\)"
        r"|Host\s+Port\s+Flags\s+Age\s+Type\s+Address\(es\)"
        r"|Tty\s+Typ\s+Tx/Rx\s+A\s+Modem\s+Roty\s+AccO\s+AccI\s+Uses\s+Noise\s+Overruns\s+Int"
        r"|PID\s+TTY\s+Allocated\s+Freed\s+Holding\s+Getbufs\s+Retbufs\s+Process"
        r"|PID\s+Runtime\(ms\)\s+Invoked\s+uSecs\s+5Sec\s+1Min\s+5Min\s+TTY\s+Process"
        r"|(?:% *)?No (?:RADIUS servers|AAA servers|SNMP users|TACACS\+ servers)"
        r"(?: (?:found|configured))?\.?"
        r"|(?:% *)?(?:CDP|LLDP|NTP|SNMP|AAA|SSH) (?:is )?not (?:active|running)\.?"
        r"|Name\s+Default RD\s+Protocols\s+Interfaces"
        r"|Interface\s+IP-Address\s+OK\?\s+Method\s+Status\s+Protocol"
        r"|Line\s+User\s+Host\(s\)\s+Idle\s+Location"
        r"(?:\s+Interface\s+User\s+Mode\s+Idle\s+Peer Address)?"
        r"|(?:Capability [Cc]odes:[^\n]*(?:\n[ \t][^\n]*)*\s+)?"
        r"Device ID\s+Local Int(?:rfce|f)\s+Hold(?:tme|-time)\s+Capability"
        r"(?:\s+Platform)?\s+Port ID"
        r"|address\s+ref clock\s+st\s+when\s+poll\s+reach\s+delay\s+offset\s+disp"
        r"(?:\s+\* sys.peer,[^\n]+)?"
        r"|(?:(?:authen|author|acct) queue=\S+\s*)+(?:permanent lists)?",
        re.IGNORECASE,
    ),
    OS.CISCO_IOSXE: re.compile(
        r"There are no active sessions|No transceiver present"
        rf"|{_EMPTY_VRRP_BRIEF}|{_EMPTY_L2TRANSPORT_VC}"
        r"|(?:(?:[\w.-]+[#>]\s*)?show platform hardware qfp active feature "
        r"alg statistics sip l7data callid [^\s|]+\s+)?"
        r"Cannot find any l7data match this callid(?:\s+[\w.-]+[#>])?"
        r"|%IPv4 CEF not running"
        r"|% Flow Monitor: '[^'\n]+' has no cache\."
        r"|\([\d.]+,[\d.]+\) entry not found"
        r"|(?:\S*#\s*show isis hostname\s+)?"
        r"Level\s+System ID\s+Dynamic Hostname\s+\(\S+\)"
        r"|(?:(?:[\w.-]+[#>]\s*)?show platform software fed switch \S+ fnf "
        r"flow-table mon-id \d+ asic \d+ start-index \d+ num-flows \d+\s+)?"
        r"(?:Internal Flow Monitors for AVC - Monitor ID: \d+, ASIC: \d+\s+"
        r"Range: \d+ to \d+ \(start_index: \d+, num_flows: \d+\)\s+=+\s+)?"
        r"No flow entries found for ASIC \d+(?:\s+[\w.-]+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show alignment\s+)?No alignment data recorded\s+"
        r"No spurious memory references have been recorded\.?(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?acm merge \S+ validate\s+)?"
        r"Validation on platform not supported(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?sh(?:ow)? lisp [^\r\n]+\s+)?"
        r"(?:LISP Site Registration Information|% Publisher \S+ not found\."
        r"|=+\s+Output for router lisp \d+\s+=+\s+% Extranet table \S+ not found\."
        r"|(?:=+\s+Output for router lisp \d+ instance-id \d+\s+=+\s+"
        r"% EID table not enabled for MAC\.\s*)+)(?:\s*\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show avc sd-service info summary\s+)?"
        r"SD-AVC is disabled(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show cloud-mgmt config updater\s+)?"
        r"service cloud-mgmt connect is disabled(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show platform hardware qfp active feature alg statistics "
        r"login clear\s+)?This ALG doesn't support displaying statistics\."
        r"(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show platform hardware qfp active interface all "
        r"statistics drop_summary subinterface clear_drop\s+)?"
        r"The drop stats were all zero(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show platform hardware qfp active datapath "
        r"infrastructure sw-hqf\s+)?Name\s+: Pri1 Pri2 None / Inflight pkts"
        r"(?:\s+[\w.-]+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show uac (?:active-port|active-vlan|uplink(?: db)?)\s+)?"
        r"Uplink Autoconfig:\s+(?:Disable|Enable\s+(?:IfName\s+UID|VlanID)"
        r"\s+State\s+L2\s+Created\s+SVI\s+IPAssign\s+IPState\s+Route\s+Static\s+Score)"
        r"(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show meraki config (?:monitor|updater)\s+)?"
        r"service meraki connect is disabled(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show version RP standby running\s+)?"
        r"(?:Load for five secs: [^\r\n]+\s+Time source is [^\r\n]+\s+)?"
        r"The standby Route-Processor is currently offline(?:\s+\S+[#>])?"
        r"|(?:(?:[\w.-]+[#>]\s*)?sh(?:ow)? logging onboard [^\r\n]+\s+)?"
        r"No continuous data(?:\s+[\w.-]+[#>])?"
        r"|(?:(?:[\w.-]+[#>]\s*)?sh(?:ow)?\s+logging\s+onboard\s+rp\s+"
        r"(?:active|standby)\s+clilog\s+detail\s+)?"
        r"-+\s+CLI LOGGING SUMMARY INFORMATION\s+-+\s+COUNT\s+COMMAND\s+-+\s+"
        r"No summary data to display\s+-+\s+-+\s+"
        r"CLI LOGGING CONTINUOUS INFORMATION\s+-+\s+"
        r"MM/DD/YYYY\s+HH:MM:SS\s+COMMAND\s+-+\s+No continuous data\s+-+"
        r"(?:\s+[\w.-]+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show wrr-queue bandwidth\s+)?"
        r"wrr-queue bandwidth is disabled(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?sh(?:ow)?\s+"
        r"(?:diagnostic\s+post|post(?:\s+switch\s+\d+)?)\s+)?"
        r"Stored system POST messages:"
        r"(?:\s+Switch \S+\s+-+\s+No POST information)+(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>] ?)?show clns is-neighbors detail\s+)?"
        r"(?:(?:Tag \S+:\s+)?System Id\s+Interface\s+State\s+Type\s+Priority"
        r"\s+Circuit Id\s+Format\s*)+(?:\S+[#>])?"
        r"|(?:(?:\S+[#>] ?)?show isis ipv6 fast-reroute ti-lfa fwd-ids(?: \d+)?\s+)?"
        r"Tag \S+:(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show crypto autovpn session peerno \d+\s+)?"
        r"Peer-No\s+Local-IP:Port\s+Peer-IP:Port\s+Local-WAN#\s+Peer-WAN#\s+"
        r"Session-Type\s+State\s+Interface\s+Initiator\s+-{3,}(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show (?:l2tp(?: tunnel| session packets(?: vcid \d+)?)?"
        r"|vpdn tunnel)\s+)?%%?No active L2TP tunnels(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>]\s*)?show subscriber session (?:all|detail)\s+)?"
        r"%No active Subscriber Sessions(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>] ?)?show hw-module \S+ security-lock status\s+)?"
        r"DEVICE NOT SUPPORTED(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>] ?)?show license eventlog(?: 2)?\s+)?"
        r"(?:Load for five secs:[^\n]*\nTime source is [^\n]*\s+)?"
        r"No EventLog Found\.(?:\s+\S+[#>])?"
        r"|(?:(?:\S+[#>] ?)?show cts credentials\s+)?"
        r"No CTS credentials exist\.(?:\s+\S+[#>])?"
        r"|(?:(?:\S*[#>]\s*)?sh(?:ow)? clns neighbors detail\s+)?"
        r"(?:Tag \S+:\s+System Id\s+Interface\s+SNPA\s+State\s+Holdtime\s+"
        r"Type\s+Protocol\s*)+(?:\S*[#>])?"
        r"|(?:(?:\S*[#>]\s*)?sh(?:ow)? isis ipv6 rib(?: [^\r\n]+)?\s+)?"
        r"IS-IS IPv6 process \S+, local RIB(?:\s+\S*[#>])?"
        r"|(?:(?:\S*[#>]\s*)?sh(?:ow)? isis rib(?: [^\r\n]+)?\s+)?"
        r"IPv4 local RIB for IS-IS process \S+\s+"
        r"IPV4 unicast topology \S+ \(TID \d+, TOPOID \S+\) =+"
        r"\s+Flex-algo \d+(?:\s+\S*[#>])?"
        r"|PIM Group-to-RP Mappings"
        r"|(?:(?:\S+[#>] *)?(?i:show ipv6 mfib (?:[\da-f:.]+ )?active)\s+)?"
        r"Active Multicast Sources - sending >= \d+ kbps\s+Default(?:\s+\S+[#>])?"
        rf"|{_NO_MULTICAST_ROUTES}|{_NO_ROUTE}"
        r"|No table maps configured\."
        r"|No interfaces found\."
        r"|Target\s+Type\s+Policy\s+Feature\s+Target range"
        r"|Channel-group listing:\s+-+"
        r"|Valid Default Gateway Address\s+EVI\s+(?:VLAN|BD)\s+MAC Address\s+Source"
        r"(?:\s+-+){6}"
        r"|EVI\s+ETAG\s+Prod\s+Router IP Addr\s+Type\s+Label\s+Tunnel ID(?:\s+-+){7}"
        r"|ESI\s+Port\s+Redund[ae]ncy Mode\s+DF Time\s+SH Label(?:\s+-+){5}"
        r"|Interface\s+PAE\s+Client\s+Status\s+-+"
        r"|Prefix-list with the last deletion/insertion NOT present"
        r"|LABEL-MIN\s+LABEL_MAX\s+STATE\s+DEFAULT"
        r"|% No entries found\."
        r"|(?:Flags: I -- IGMP snooping[^\n]*(?:\n[ \t]+E -- EVPN sync)?\s+)?"
        r"Vlan\s+Group(?:/source)?\s+Type\s+Version\s+Port List\s+-+"
        r"|VLAN\s+SVI_MTU\s+MinMTU\(port\)\s+MaxMTU\(port\)\s+MTU_Mismatch(?:\s+-+){5}"
        r"|Device is in Controller mode\s+Check in the Controller for Information"
        r"|IPv4 Multicast Default Forwarding Table not found"
        r"|IGMP Connected Group Membership\s+Group Address\s+Interface\s+Uptime\s+"
        r"Expires\s+Last Reporter\s+Group Accounted"
        r"|MSDP Source-Active Cache - 0 entries"
        rf"|No neighbors found\.|{_NO_IGMP_GROUPS}"
        r"|Legend:\s+XC ST=[^\n]+\n(?:[ \t]+\S[^\n]*\n)+\s*XC ST\s+Segment 1\s+S1\s+"
        r"Segment 2\s+S2\s+[-+]+"
        r"|SW\s+PID\s+Serial#\s+Status\s+Sys Pwr\s+PoE Pwr\s+Watts(?:\s+-+){7}"
        r"|no MPLS apps enabled or MPLS not enabled on any interfaces"
        r"|MAC Address\s+EVI\s+BD\s+ESI\s+Ether Tag\s+Next Hop\(s\)(?:\s+-+){6}"
        r"|IP Address\s+EVI\s+BD\s+MAC Address\s+Next Hop\(s\)(?:\s+-+){5}"
        r"|Interface\s+Minimum\s+Reload"
        r"|Record Name\s+Endpoint\s+EndPoint Type\s+Threshold\(ms\)\s+Multiplier\s+"
        r"Interval\(s\)\s+Tracker-Type"
        r"|Interface\s+VNI\s+Multicast-group\s+VNI state\s+Mode\s+(?:VLAN|BD)"
        r"\s+cfg vrf"
        r"|(?:'M' - MAC entry download flag\s+'A' - Adjacency download flag\s+"
        r"'4' - IPv4 flag\s+'6' - IPv6 flag\s+)?Interface\s+VNI\s+Type\s+Peer-IP"
        r"\s+RMAC/Num_RTs\s+eVNI\s+state\s+flags\s+UP time"
        r"|Legend: Attrb --> [^\n]*(?:\n[ \t][^\n]*)*\n=+"
        r"|(?:(?:\S+[#>]\s*)?(?i:show policy-firewall sessions platform "
        r"destination-port \d+)\s+)?"
        r"--show platform hardware qfp active feature firewall datapath scb "
        r"any any any \d+ any all any --\s+"
        r"\[s=session\s+i=imprecise channel c=control channel\s+d=data channel "
        r"u=utd inspect A/D=appfw action allow/deny\](?:\s+\S+[#>])?"
        r"|Slot\s+Type\s+State\s+Insert time \(ago\)\s+-+\s+-+\s+-+\s+-+"
        r"|(?:\*\*State Acronym:[^\n]+\s+)?Resource\s+Usage\s+Max\s+Warning\s+"
        r"Critical\s+State\s+-+"
        r"|PID\s+Runtime\(ms\)\s+Invoked\s+uSecs\s+5Sec\s+1Min\s+5Min\s+TTY\s+Process"
        r"|Pid\s+Text\s+Data\s+Stack\s+Dynamic\s+RSS\s+Name\s+-+"
        r"|Current Boot Variables:(?:\s+Boot Variables on next reload:)?"
        r"|!Contextual Config Diffs:"
        r"|(?:File Systems:\s+)?Size\(b\)\s+Free\(b\)\s+Type\s+Flags\s+Prefixes"
        r"|Tty\s+(?:Line\s+)?Typ\s+Tx/Rx\s+A\s+Modem\s+Roty\s+AccO\s+AccI\s+"
        r"Uses\s+Noise\s+Overruns\s+Int"
        r"|Line\s+User(?:\s+Interface\s+User\s+Mode\s+Idle\s+Peer Address)?"
        r"|CPP \d+:\s+5 secs\s+1 min\s+5 min\s+60 min"
        r"|(?:Account Information:\s+Smart Account: <none>\s+"
        r"Virtual Account: <none>\s+)?"
        r"License Usage:\s+License\s+Entitlement Tag\s+Count Status\s+-+"
        r"(?:\s+No licenses in use)?"
        r"|The process for the command is not responding or is otherwise unavailable"
        r"|(?i:(?:%\s*)?NETCONF(?:-YANG)? (?:is )?not (?:active|running)\.?)"
        r"|(?:[RCS]: Global-lock on \w+ datastore\s+)*"
        r"session-id\s+transport\s+username\s+"
        r"source-host\s+global-lock(?:\s+-+)?"
        r"|Protocol\s+Address\s+Age \(min\)\s+Hardware Addr\s+Type\s+Interface"
        r"(?:\s+<redacted>)*"
        rf"|{_NO_ISIS_NEIGHBORS}|{_NO_EIGRP_NEIGHBORS}"
        r"|(?:(?:Tag \S+:\s+)?IS-IS Level-[12] Link State Database:\s+"
        r"LSPID\s+LSP Seq Num\s+LSP Checksum\s+LSP Holdtime/Rcvd\s+ATT/P/OL\s*)+"
        r"|(?:For address family: [\w-]+(?: [\w-]+)*\s*)+"
        r"|(?i:(?:%\s*)?(?:(?:LLDP|CDP|UDLD|MST|ISAKMP|IPsec|"
        r"GDOI|DHCP snooping|Spanning tree)"
        r"\s+(?:is\s+)?)?not (?:active|running)\.?)"
        r"|no spanning tree info available for \S+"
        r"|% Switch is not in mst mode|No Virtual LANs configured\."
        r"|Spanning tree instance\(s\) for vlan \d+ does not exist\."
        r"|Global LLDP Information:"
        r"|Port\s+Device Name\s+Device ID\s+Port ID\s+Neighbor State"
        r"(?:\s+-+(?:\s+-+){4})?"
        r"(?:\s+Total number of bidirectional entries displayed: 0)?"
        r"|MacAddress\s+IpAddress\s+Lease\(sec\)\s+Type\s+VLAN\s+Interface"
        r"(?:\s+-+(?:\s+-+){5})?"
        r"|ErrDisable Reason\s+Detection\s+Mode(?:\s+-+\s+-+\s+-+)?"
        r"|(?:Mst Instance|Vlan|Interface)\s+Role\s+Sts\s+Cost\s+Prio\.Nbr\s+Type"
        r"(?:\s+-+(?:\s+-+){5})?"
        r"|Port\s+Name\s+Status\s+Vlan\s+Duplex\s+Speed\s+Type"
        r"|Port\s+Mode\s+Encapsulation\s+Status\s+Native vlan"
        r"(?:\s+Port\s+Vlans [^\n]+)*"
        r"|(?:Port\s+(?:In|Out)Octets\s+(?:In|Out)UcastPkts\s+"
        r"(?:In|Out)McastPkts\s+(?:In|Out)BcastPkts\s*)+"
        r"|Address\s+Interface\s+Ver/\s+Nbr\s+Query\s+DR\s+DR"
        r"\s+Mode\s+Count\s+Intvl\s+Prior"
        r"|% Multicast not enabled for vrf \S+"
        r"|PIM Neighbor Table\s+(?:[^\n]+\n)*Neighbor\s+Interface"
        r"\s+Uptime/Expires\s+Ver\s+DR\s+Address\s+Prio/Mode"
        r"|IPSLAs Latest Operation Summary\s+Codes:[^\n]+\s+All Stats[^\n]+"
        r"\s+ID\s+Type\s+Destination\s+Stats\s+Return\s+Last\s+Code\s+Run\s+-+"
        r"|EIGRP-IPv6 Topology Table for AS\(\d+\)/ID\([^)]+\)"
        r"\s+Codes:[^\n]+\s+r - reply Status, s - sia Status"
        r"|address\s+ref clock\s+st\s+when\s+poll\s+reach\s+delay"
        r"\s+offset\s+disp(?:\s+\* sys.peer,[^\n]+)?"
        r"|(?i:(?:%\s*)?(?:(?:IPv6 )?(?:NTP|PIM|SNMP|EIGRP|OSPFv3|OSPF"
        r"|TACACS\+?|AAA)(?: agent| process)? (?:is )?)?"
        r"not (?:active|running|enabled|configured)\.?)"
        r"|STATIC routemaps\s+DYNAMIC routemaps"
        r"(?:\s+Current active dynamic routemaps\s*=\s*0)?"
    ),
    OS.CISCO_IOSXR: re.compile(
        r"(?:\w{3} \w{3} +\d+ [\d:.]+ \S+(?:\s+|$))?"
        r"(?:No IS-IS instances found"
        r"|(?:(?:\S*#\s*)?show controllers? optics \S+ "
        r"(?:observable-info|prbs-capability-info)\s+"
        r"(?:\w{3} \w{3} +\d+ [\d:.]+ \S+\s+)?)?"
        r"(?:Observable|PRBS capability) information is not available on the port"
        r"(?:\s+\S*#)?"
        r"|(?i:(?:%\s*)?(?:NTP|QoS|NetFlow|Flow (?:monitor|exporter)|SDR)"
        r"(?: process)? (?:is )?not (?:active|running|configured)\.?)"
        r"|flow exporter-map \S+(?:\s+!)*"
        r"|% No IS-IS instances are configured to (?:use \S+|run IPv[46] Unicast)"
        r"|No interfaces to show"
        r"|No interfaces found\.|No ranges found\.|No PIM VRFs exist"
        r"|No (?:interfaces|neighbors) found for VRF \S+\."
        r"|Peer not found"
        r"|(?:(?:\S*#\s*)?sh(?:ow)? bgp [^\n]+\n\s*"
        r"(?:\w{3} \w{3} +\d+ [\d:.]+ \S+\s+)?)?"
        r"% Neighbor not found(?:\s+\S*#)?"
        r"|No matching entries for Process summary"
        r"|No matching entry found|% EIGRP: EIGRP not configured"
        r"|PCE process may not be running|No routes in this topology"
        r"|No routes in the RIP database to show"
        r"|Routes held in RIP's topology database:"
        r"|No data to retrieve|This command is only supported on LC"
        r"|(?:\S*#\s*show cdp\s+)?% CDP is not enabled"
        r"|(?:show controllers \S+\s+\w{3} \w{3} +\d+ [\d:.]+ \S+\s+)?"
        r"Command not supported on this interface"
        r"|(?:(?:\S*#\s*)?sh(?:ow)? controllers optics \S+ "
        r"(?:appsel (?:advertised|detailed)|prbs-info)\s+"
        r"(?:\w{3} \w{3} +\d+ [\d:.]+ \S+\s+)?)?"
        r"(?:Application code information is not available on the optics"
        r"|PRBS information is not available on the port)(?:\s+\S+#)?"
        r"|(?:Legend:\n(?:[ \t]+\w+[ \t]+- [^\n]+\n)+\s*)?"
        r"Ethernet Segment Id\s+Interface\s+Nexthops(?:\s+-+){3}"
        r"|VPN-ID\s+Encap\s+Ethernet Segment Id\s+EtherTag\s+Label(?:\s+-+){5}"
        r"|Lease\s+MAC Address\s+IP Address\s+State\s+Remaining\s+Interface\s+VRF\s+"
        r"Sublabel(?:\s+-+){7}"
        r"|(?:IPv[46] Groups:\s+P indicates configured to preempt\.\s+\|\s+"
        r"Interface\s+Grp\s+Pri\s+P\s+State\s+Active addr\s+Standby addr\s+"
        r"Group addr\s*)+"
        r"|Interface\s+LDP\s+Tunnel\s+Static\s+Enabled(?:\s+-+){5}"
        r"|Type\s+NodeName\s+NodeState\s+RedState\s+PartnerName\s+-+"
        r"|address\s+ref clock\s+st\s+when\s+poll\s+reach\s+delay\s+offset"
        r"\s+disp(?:\s+\* [^\n]+)?"
        r"|Flow (?:Exporter|Monitor)(?: Map)?\s*:\s*\S+(?:\s+-+)?"
        r"|(?:node:\s*\S+\s+-+\s*)+"
        r"|Interface \S+[^\n]* -- input policy(?:\s+-+)?"
        r"|(?:Active Packages:[^\n]*\s+Label:[^\n]*\s+)?"
        r"Optional Packages\s+Version(?:\s+-+){1,2}"
        r"|% (?:BGP(?: instance '[^'\n]+')?|BPM) (?:is )?not (?:active|running)"
        r"|Neighbor\s+Spk\s+AS\s+Description\s+Up/Down\s+NBRState"
        r"|(?:Number of BGP instances: 0\s+)?ID\s+Placed-Grp\s+Name\s+AS\s+VRFs"
        r"\s+Address Families\s+-+"
        r"|(?:VRF: \S+\s+-+\s*)+"
        r"|BGP Process Information:"
        r"|% BGP(?: instance '[^'\n]+'| is)? not (?:running|active)\.?"
        r"|(?:(?:BGP |VRF ID:|Non-stop routing |Table ID:|Status codes:|"
        r" +i - internal|Origin codes:)[^\n]*\n+)*[ \t]*Network\s+Next Hop\s+"
        r"(?:Rcvd Label\s+Local Label|Metric\s+LocPrf\s+Weight\s+Path)"
        r"(?:\s+Route Distinguisher(?: Version)?:[^\n]*)*"
        r"(?:\s+Processed 0 prefixes, 0 paths)?"
        r"|(?:(?:BGP |VRF ID:|Non-stop routing |Table ID:)[^\n]*\n+)*"
        r"(?:Process\s+RcvTblVer\s+bRIB/RIB\s+LabelVer\s+ImportVer\s+"
        r"SendTblVer\s+StandbyVer(?:\s+Speaker(?:\s+\d+){6})?\s*)?"
        r"Neighbor\s+Spk\s+AS\s+MsgRcvd\s+MsgSent\s+TblVer\s+InQ\s+OutQ"
        r"\s+Up/Down\s+St/PfxRcd"
        r"|(?:(?:BGP |VRF ID:|Non-stop routing |Table ID:)[^\n]*\n+)*"
        r"Process\s+RcvTblVer\s+bRIB/RIB\s+LabelVer\s+ImportVer\s+"
        r"SendTblVer\s+StandbyVer"
        r"|(?:BGP instance \d+: '[^'\n]+'\s*\n=+\s*\n+)?"
        r"% None of the requested address families are configured"
        r" for instance '[^'\n]+'\(\d+\)"
        r"|Legend: pp = Partially Programmed\."
        r"|No references to this set or policy were found"
        r"|(?i:(?:%\s*)?(?:RSVP|MPLS[- ]TE|MPLS Traffic Engineering)"
        r"(?: process)? (?:is )?not (?:active|running|enabled|configured)\.?)"
        r"|(?:Global Neighbor:\s+\S+\s+)?Interface Neighbor\s+Interface(?:\s+-+\s+-+)?"
        r"|Type\s+Destination Add\s+DPort\s+Proto/ExtTunID\s+PSBs\s+RSBs\s+Reqs"
        r"(?:(?:\s+-+){7})?"
        r"|(?:\*: RDM: Default I/F B/W %[^\n]*\s+)?Interface\s+MaxBW \(bps\)"
        r"\s+MaxFlow \(bps\)\s+Allocated \(bps\)\s+MaxSub \(bps\)(?:(?:\s+-+){5})?"
        r"|Tunnel\s+LSP\s+Destination\s+Source\s+Tun\s+FRR\s+LSP\s+Path"
        r"\s+Name\s+ID\s+Address\s+Address\s+State\s+State\s+Role\s+Prot"
        r"(?:(?:\s+-+){8})?"
        r"|TUNNEL NAME\s+DESTINATION\s+STATUS\s+STATE"
        r"|(?:TUNNEL NAME\s+DESTINATION\s+STATUS\s+STATE\s+)?"
        r"Displayed 0 \(of 0\) heads, 0 \(of 0\) midpoints, 0 \(of 0\) tails"
        r"(?:\s+Displayed 0 up, 0 down, 0 recovering, 0 recovered heads)?"
        r"|(?:% )?(?i:(?:L2VPN|L2FIB|EVPN)(?: process| forwarding)?"
        r"(?: is)? not (?:active|running)\.?)"
        r"|Segment 1\s+Segment 2\s+State(?:\s+-+(?:\s+-+){2})?"
        r"|VPN-ID\s+Encap\s+Bridge Domain\s+Type(?:\s+-+(?:\s+-+){3})?"
        r"|L2FIB Platform Capabilities:"
        r"|Messages exchanged with L2FIB Collaborators:\s+-+\s+"
        r"Message\s+Count\s+Info1\s+Info2\s+Time\s+=+(?:\s+=+){4}"
        r"|(?:Legend: pp = Partially Programmed\.\s+)?"
        r"Bridge Group:Bridge-Domain Name\s+ID\s+State\s+Num ACs/up\s+"
        r"Num PWs/up\s+Num PBBs/up\s+Num VNIs/up\s+-+(?:\s+-+){6}"
        r"|(?:Legend: ST = State,[^\n]+\s+SB = Standby,[^\n]+"
        r"\s+LU = Local Up,[^\n]+\s+)?"
        r"XConnect\s+Segment 1\s+Segment 2\s+Group\s+Name\s+ST\s+"
        r"Description\s+ST\s+Description\s+ST\s+-+(?:\s+-+){2}"
        r"|VPN-ID\s+Encap\s+MAC address\s+IP address\s+Nexthop\s+Label\s+SID"
        r"\s+-+(?:\s+-+){6}"
        r"|(?:%\s*)?(?:CDP|LLDP|SSH [Ss]erver|IS-IS)(?: is)? not "
        r"(?:active|running|enabled)\.?"
        r"|(?:Requested neighbor name '\S+' not found in "
        r"hostname table of IS-IS \S+\s*)+"
        r"|id\s+chan\s+pty\s+location\s+userid\s+host\s+ver\s+authentication"
        r"\s+connection type(?:\s+-+)?"
        r"|Global CDP information:|[-\s]*SSH Server Parameters[-\s]*"
        r"|Statistics for interface [^\n]+(?:\s+(?:Ingress|Egress):)*"
        r"|(?:Capability Codes:[^\n]+\s+[^\n]+\s+)?Device ID\s+Local Intrfce\s+"
        r"Holdtme\s+Capability\s+Platform\s+Port ID"
        r"|Name\s+\| IG\s+\| State[^\n]+\s+\|[^\n]+\s+[-|]+"
        r"|(?:IS-IS \S+ Level-[12] adjacencies:\s+System Id\s+Interface\s+SNPA\s+"
        r"State\s+Hold\s+Changed\s+NSF\s+IPv4\s+IPv6\s+BFD\s+BFD"
        r"(?:\s+Total adjacency count: 0)?\s*)+"
        r"|(?:IS-IS \S+\s+(?:IPv[46] Unicast\s+)?IS Label Table\s+"
        r"Label\s+Prefix\s+(?:Algorithm\s+)?Interface\s+[- ]+\s*)+"
        r"|(?:IS-IS \S+ IS Topology Summary [^\n]+\s+L[12][^\n]*\s+Reach[^\n]+"
        r"\s+In Top[^\n]*\s+[- ]+\s*)+"
        r"|(?:IS-IS \S+ \(Level-[12]\) Link State Database\s+LSPID\s+LSP Seq Num"
        r"\s+LSP Checksum\s+LSP Holdtime/Rcvd\s+ATT/P/OL"
        r"(?:\s+Total Level-[12] LSP count: 0\s+Local Level-[12] LSP count: 0)?\s*)+"
        r"|(?:VRF: \S+\s+% No matching routes found\s*)+"
        r"|% No matching routes found"
        r"|(?i:(?:%\s*)?(?:MPLS )?"
        r"(?:(?:LDP|CEF|MPLS|BGP)(?: process)?(?: is)? )?not (?:running|active)\.?)"
        r"|(?:Local\s+Outgoing\s+Prefix|Tunnel\s+Outgoing)\s+"
        r"Outgoing\s+Next Hop\s+Bytes"
        r"\s+(?:Label\s+Label\s+or ID|Name\s+Label)\s+"
        r"Interface\s+Switched(?:\s+-+){5,6}"
        r"|(?:(?:VRF: \S+\s+_+\s*)?Prefix\s+Next Hop\s+Interface(?:\s+-+){3}\s*)+"
        r"|(?:VRF: \S+\s+_+\s*)+"
        r"|Interface\s+VRF Name\s+Config\s+Enabled\s+"
        r"IGP-Auto-Cfg\s+TE-Mesh-Grp cfg(?:\s+-+){6}"
        r"|Peer\s+GR\s+NSR\s+Up Time\s+Discovery\s+Addresses\s+Labels"
        r"(?:\s+ipv4\s+ipv6){3}(?:\s+-+){7}"
        r"|LDP Parameters:|AFIs\s*:"
        r"|Route Source\s+Routes\s+Backup\s+Deleted\s+Memory\(bytes\))?"
    ),
}


# These replies can follow the echoed command, a timestamp and a caret line, and
# come before the next prompt.
_BEFORE_REPLY = r"(?:[^\n]*\n){0,3}\s*"
_AFTER_REPLY = r"[ \t]*(?:\n\s*[^\n]*)?"

_REJECTED = re.compile(
    _BEFORE_REPLY + r"(?P<reply>% ?(?:Invalid input|Invalid command"
    r"|Incomplete command|Ambiguous command)[^\n]*"
    r"|bad command name \S+ \(line \d+ column \d+\))\r?" + _AFTER_REPLY,
    re.I,
)
# The CLI accepted these commands but could not carry them out.
_FAILED = re.compile(
    r"%Error: Invalid file: \S+"
    r"|Error: show meraki migration - No memory left"
    r"|Cannot proceed, database is currently being modified"
)
_FEATURE_OFF = re.compile(
    _BEFORE_REPLY + r"(?P<reply>(?:% ?)?(?P<feature>[\w-]+)(?: [\w-]+)?(?: is)?"
    r" (?:not (?:active|running|enabled)|turned off)\.?)" + _AFTER_REPLY,
    re.I,
)
# Within a reply already known to be empty, these words mean a feature is off.
_OFF_WORDS = re.compile(
    r"(?:\w{3} \w{3} +\d+ [\d:.]+ \S+\s+|(?:\S+[#>]\s*)?show [^\n]+\n\s*)?"
    r"(?P<reply>[^\n]*\bnot (?:be )?(?:active|running|enabled|configured)\b[^\n]*"
    r"|[^\n]+:\s+Disable)(?:\s+\S+[#>])?",
    re.I,
)

# Commands that report whether a feature is on, so "not enabled" is their data.
_STATUS_COMMANDS = {"show cdp", "show lldp", "show cisp summary"}


def _source_order_for_mode(mode: ExecutionMode) -> tuple[ParserSource, ...]:
    if mode is ExecutionMode.CENTRALIZED_FIRST_FALLBACK:
        return ("built_in", "local")
    if mode is ExecutionMode.LOCAL_FIRST_FALLBACK:
        return ("local", "built_in")
    return ("local",)


def _is_empty_reply(os: OS, command: str, text: str) -> bool:
    """Recognize replies with nothing to report, such as bare table headings."""
    if os is OS.CISCO_ACI and _empty_table(_ACI_HEADERS, command, text):
        return True
    if os is OS.CISCO_ISE and _empty_table(_ISE_HEADERS, command, text):
        return True
    if (
        os is OS.CISCO_IOS
        and re.fullmatch(
            r"show policy-map interface \S+ (?:input|output)",
            " ".join(command.lower().split()),
        )
        and re.fullmatch(r"[A-Za-z][\w-]*\d[\d/.:]*", text)
    ):
        return True
    if os is OS.CISCO_IOSXE and _empty_iosxe_table(command, text):
        return True
    if os is OS.CISCO_IOSXR and _empty_xr_macsec(command, text):
        return True
    nothing = _NOTHING_TO_REPORT.get(os)
    return bool(nothing and nothing.fullmatch(text))


_NXOS_MACSEC_SHUTDOWN = re.compile(
    r"(?:(?:\S*#\s*)?show\s+macsec\s+[^\n|]+\n\s*)?"
    r"-+\s+(?P<reply>Macsec is shutdown)\s+-+(?:\s+\S*#)?",
    re.IGNORECASE,
)


def _feature_off_reply(command: str, text: str) -> str | None:
    """Return the line that says the command's own feature is off, if any."""
    words = command.lower().split()
    match = _FEATURE_OFF.fullmatch(text)
    if (
        match
        and match["feature"].lower() in words
        and " ".join(words) not in _STATUS_COMMANDS
    ):
        return match["reply"]
    return None


def _rejection(text: str) -> str | None:
    """Say why the command returned no output, if it was rejected or failed."""
    if rejected := _REJECTED.fullmatch(text):
        return f"the device rejected the command: {rejected['reply']!r}"
    return f"the command failed: {text!r}" if _FAILED.fullmatch(text) else None


def output_error(os: OS, command: str, output: str) -> MuninnError | None:
    """Return the exception that fits output without data, None if it may have some.

    Muninn raises it before running a parser, so it doesn't depend on which one runs.
    """
    text = output.strip()
    os_name = os.value.name
    if not text:
        return EmptyOutputError(os_name, command)
    # These replies are short; the patterns never run on long ones.
    if len(text) > _MAX_EMPTY_REPLY:
        return None
    if msg := _rejection(text):
        return CommandRejectedError(os_name, command, msg)
    # The status command returns this same line as structured status data.
    if (
        os is OS.CISCO_NXOS
        and " ".join(command.lower().split()) == "show ngoam loop-detection summary"
        and re.fullmatch(
            r"(?:\S+#\s*show ngoam loop-detection summary\s+)?"
            r"ERROR: Loop detection is not enabled(?:\s+\S+#)?",
            text,
            re.I,
        )
    ):
        return FeatureNotEnabledError(
            os_name, command, "ERROR: Loop detection is not enabled"
        )
    if reply := _feature_off_reply(command, text):
        return FeatureNotEnabledError(os_name, command, reply)
    if os is OS.CISCO_NXOS and command.lower().startswith("show macsec "):
        if shutdown := _NXOS_MACSEC_SHUTDOWN.fullmatch(text):
            return FeatureNotEnabledError(os_name, command, shutdown["reply"])
    if _is_empty_reply(os, command, text):
        if off := _OFF_WORDS.fullmatch(text):
            return FeatureNotEnabledError(os_name, command, off["reply"])
        return EmptyOutputError(os_name, command)
    return None


@functools.cache
def _registered_commands(
    parser_cls: type[BaseParser[Any, Any]],
) -> list[tuple[OS, str]]:
    """Return each OS and command of a parser, the primary registration first."""
    registrations: list[Registration] = vars(parser_cls).get(
        "_muninn_registrations", []
    )
    return [
        (
            registration.os,
            _build_command_spec(
                os=registration.os,
                command=registration.command,
                doc_template=registration.doc_template,
                parser_cls=parser_cls,
                source="built_in",
            ).doc_template,
        )
        for registration in registrations
    ]


@functools.cache
def _direct_runtime() -> MuninnRuntime | None:
    """Return the runtime direct calls use for local parsers, None if none are set.

    The configuration is read once per process: reading it costs about 60 times
    as much as a typical parse.
    """
    runtime = MuninnRuntime()
    if not runtime.configuration.get_autoload_parser_paths():
        return None
    runtime.reload_configuration = False
    runtime.load_builtin_parsers()
    return runtime


@functools.cache
def _local_route(parser_cls: type[BaseParser[Any, Any]]) -> tuple[OS, str] | None:
    """Return the first registration a local parser also handles, if any."""
    runtime = _direct_runtime()
    if runtime is None:
        return None
    runtime.load_configured_parsers()
    order = _source_order_for_mode(runtime.configuration.get_execution_mode())
    # ponytail: looks up pattern registrations by their doc template, so a local
    # override of a pattern command whose template doesn't match its own regex is
    # missed; compare registrations directly if that comes up.
    for os, command in _registered_commands(parser_cls):
        try:
            candidates = runtime.registry.get_parser_candidates(os, command, order)
        except ParserNotFoundError:
            continue
        if any(candidate.source == "local" for candidate in candidates):
            return os, command
    return None


def select_directly(
    parser_cls: type[BaseParser[Any, Any]], output: str
) -> tuple[type[BaseParser[Any, Any]], object]:
    """Run a direct call the way ``Muninn`` would, and say which parser answered.

    When a configured local parser handles one of the parser's commands, the call
    goes through ``Muninn``'s selection, with its execution mode and fallback.
    Otherwise only this parser runs. The call doesn't say which OS the output came
    from. If the OSes the parser is registered for disagree on whether the output
    has data, the parser decides.
    """
    runtime = _direct_runtime()
    if runtime and (route := _local_route(parser_cls)):
        return runtime._select(*route, output)

    commands = _registered_commands(parser_cls)
    errors = [output_error(os, command, output) for os, command in commands]
    known = next((error for error in errors if error), None)
    if known and all(errors):
        raise known

    os, command = commands[0]
    name = parser_cls.__name__
    try:
        result = run_parser(parser_cls, output)
    except (EmptyOutputError, CommandRejectedError):
        raise
    except Exception as exc:
        msg = f"{name} raised {type(exc).__name__}: {exc}"
        raise known or ParseError(os.value.name, command, msg) from exc
    if result is None or (_is_invalid_result(result) and _fallback_on_invalid()):
        msg = f"{name} returned an invalid result ({result!r})"
        raise known or ParseError(os.value.name, command, msg)
    return parser_cls, result


@functools.cache
def _fallback_on_invalid() -> bool:
    runtime = _direct_runtime()
    configuration = runtime.configuration if runtime else Configuration()
    return configuration.get_fallback_on_invalid_result()


def _is_invalid_result(result: object) -> bool:
    return result is None or result == {}


def _register_module_parsers(
    registry: RuntimeRegistry,
    module: ModuleType,
    source: ParserSource,
) -> None:
    for value in vars(module).values():
        if not isinstance(value, type):
            continue
        if BaseParser not in value.__bases__:
            continue
        if not hasattr(value, "_muninn_registrations"):
            continue
        for registration in value._muninn_registrations:
            registry.register_parser(
                registration.os,
                registration.command,
                value,
                source=source,
                doc_template=registration.doc_template,
            )


# The built-in parsers are identical for every runtime, so they are registered
# once per process and shared read-only as the base of each runtime's registry.
# Building them into a private copy per runtime cost about 0.4 MB and 70 ms
# each, which adds up when hundreds of runtimes exist in one process.
_builtin_registry: tuple[RuntimeRegistry, tuple[str, ...]] | None = None
_builtin_registry_lock = threading.Lock()


def _shared_builtin_registry() -> tuple[RuntimeRegistry, tuple[str, ...]]:
    """Return the process-wide built-in registry, building it on first use.

    The lock makes concurrent first calls build the registry exactly once.
    It is built into a local variable and published with one assignment, so
    a caller never sees a partially populated registry. Once built, callers
    take the unlocked fast path. A failed build publishes nothing, and the
    next call retries it.
    """
    global _builtin_registry  # noqa: PLW0603
    shared = _builtin_registry
    if shared is not None:
        return shared

    with _builtin_registry_lock:
        if _builtin_registry is None:
            import muninn.parsers

            registry = RuntimeRegistry()
            imported_modules: list[str] = []
            for module_info in pkgutil.walk_packages(
                muninn.parsers.__path__, prefix=muninn.parsers.__name__ + "."
            ):
                module = importlib.import_module(module_info.name)
                _register_module_parsers(registry, module, source="built_in")
                imported_modules.append(module_info.name)
            _builtin_registry = (registry, tuple(imported_modules))
        return _builtin_registry


def _local_package_prefix(root: Path) -> str:
    """Give each resolved overlay path its own import namespace."""
    name = f"_muninn_local_{uuid5(NAMESPACE_URL, root.as_uri()).hex}"
    if name not in sys.modules:
        # A namespace package lets Python resolve relative imports normally
        # without adding the overlay directory to the process-wide sys.path.
        spec = ModuleSpec(name, loader=None, is_package=True)
        spec.submodule_search_locations = [str(root)]
        sys.modules.setdefault(name, module_from_spec(spec))
    return name + "."


def _import_local_parsers(
    registry: RuntimeRegistry,
    paths: list[str | Path] | tuple[str | Path, ...],
) -> list[str]:
    """Import the modules under each path and register their parsers as local."""
    imported_modules: list[str] = []
    for path in paths:
        resolved_path = Path(path).expanduser().resolve()
        if not resolved_path.exists() or not resolved_path.is_dir():
            msg = f"Parser path does not exist or is not a directory: {resolved_path}"
            raise ValueError(msg)

        prefix = _local_package_prefix(resolved_path)
        for module_info in pkgutil.walk_packages([str(resolved_path)], prefix=prefix):
            module = importlib.import_module(module_info.name)
            _register_module_parsers(registry, module, source="local")
            imported_modules.append(module_info.name.removeprefix(prefix))
    return imported_modules


@functools.cache
def _shared_local_registry(
    paths: tuple[Path, ...], builtins: RuntimeRegistry | None
) -> RuntimeRegistry:
    """Return the configured local parsers, registered once per process."""
    registry = RuntimeRegistry(base=builtins)
    _import_local_parsers(registry, paths)
    return registry


class MuninnRuntime:
    """Runtime with its own configuration and parser registry.

    Built-in parsers live in a process-wide registry that every runtime reads
    but none writes, so parsers one runtime registers never reach another.
    """

    def __init__(
        self,
        configuration: Configuration | None = None,
        autoload_builtins: bool = True,
    ) -> None:
        """Create a runtime with its own configuration and registry."""
        self.configuration = configuration or Configuration()
        self.registry = RuntimeRegistry()
        self.reload_configuration = True
        self._autoload_builtins = autoload_builtins
        self._builtins_loaded = False
        self._configured_paths: tuple[Path, ...] | None = None

    def load_builtin_parsers(self) -> list[str]:
        """Make the built-in parsers available to this runtime.

        The first call in a process imports and registers them; later calls,
        from this or any other runtime, reuse that registry.
        """
        imported_modules = _shared_builtin_registry()[1]
        self._builtins_loaded = True
        self.registry.set_base(self._shared_base())
        return list(imported_modules)

    def load_local_parsers(
        self,
        paths: list[str | Path] | tuple[str | Path, ...] | None = None,
    ) -> list[str]:
        """Load and register local parser modules into this runtime."""
        overlay_paths = (
            self.configuration.get_parser_paths() if paths is None else paths
        )
        return _import_local_parsers(self.registry, overlay_paths)

    def load_configured_parsers(self) -> None:
        """Use the parser paths set by env var or API, once; later calls do nothing.

        The parsers come from a registry shared by every runtime with the same
        paths, so a new runtime doesn't import and register them again.
        """
        if self._configured_paths is None:
            self._configured_paths = self.configuration.get_autoload_parser_paths()
            self.registry.set_base(self._shared_base())

    def _shared_base(self) -> RuntimeRegistry | None:
        builtins = _shared_builtin_registry()[0] if self._builtins_loaded else None
        if not self._configured_paths:
            return builtins
        return _shared_local_registry(self._configured_paths, builtins)

    def _prepare_parse_candidates(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
    ) -> tuple[
        ExecutionMode, list[tuple[ParserSource, str]], list[ParserCandidate], bool
    ]:
        if self._autoload_builtins and not self._builtins_loaded:
            self.load_builtin_parsers()

        if self.reload_configuration:
            self.configuration.reload()
        self.load_configured_parsers()
        execution_mode = self.configuration.get_execution_mode()
        source_order = _source_order_for_mode(execution_mode)
        candidates = self.registry.get_parser_candidates(
            os, command, source_order=source_order
        )
        candidate_order = [
            (candidate.source, candidate.parser_cls.__name__)
            for candidate in candidates
        ]
        fallback_on_invalid_result = self.configuration.get_fallback_on_invalid_result()
        return (
            execution_mode,
            candidate_order,
            candidates,
            fallback_on_invalid_result,
        )

    def _log_candidate_order(
        self,
        resolved_os: OS,
        command: str,
        execution_mode: ExecutionMode,
        candidate_order: list[tuple[ParserSource, str]],
    ) -> None:
        logger.debug(
            "Parser candidate order for os=%s command=%r mode=%s: %s",
            resolved_os.value.name,
            command,
            execution_mode.value,
            [f"{source}:{name}" for source, name in candidate_order],
        )

    def _try_candidate(
        self,
        candidate: ParserCandidate,
        resolved_os: OS,
        command: str,
        output: str,
        fallback_on_invalid_result: bool,
    ) -> tuple[dict[str, Any] | None, str | None]:
        parser_cls = candidate.parser_cls
        source = candidate.source
        logger.debug(
            "Attempting parser %s source=%s for os=%s command=%r",
            parser_cls.__name__,
            source,
            resolved_os.value.name,
            command,
        )

        try:
            result = run_parser(parser_cls, output)
        except (EmptyOutputError, CommandRejectedError):
            # These describe the output, so another parser can't do better.
            raise
        except Exception as exc:
            reason = f"exception:{type(exc).__name__}"
            logger.debug(
                "Fallback triggered for parser %s source=%s reason=%s",
                parser_cls.__name__,
                source,
                reason,
                exc_info=True,
            )
            detail = str(exc)
            outcome = f"raised {type(exc).__name__}"
            return None, f"{outcome}: {detail}" if detail else outcome

        if result is None and not fallback_on_invalid_result:
            logger.debug(
                "Parser %s source=%s returned None; trying next candidate",
                parser_cls.__name__,
                source,
            )
            return None, "returned None"

        if fallback_on_invalid_result and _is_invalid_result(result):
            reason = "invalid_result"
            logger.debug(
                "Fallback triggered for parser %s source=%s reason=%s",
                parser_cls.__name__,
                source,
                reason,
            )
            return None, f"returned an invalid result ({result!r})"

        logger.debug(
            "Parser selected %s source=%s for os=%s command=%r",
            parser_cls.__name__,
            source,
            resolved_os.value.name,
            command,
        )
        return cast(dict[str, Any], result), None

    def parse(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        output: str,
    ) -> dict[str, Any]:
        """Parse CLI output into structured data with policy-based fallback."""
        return self._select(os, command, output)[1]

    def parse_with_nulls(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        output: str,
    ) -> dict[str, Any]:
        """Like ``parse``, with fields the device did not report set to ``None``."""
        parser_cls, result = self._select(os, command, output)
        return fill_nulls(result, parser_cls.result_schema())

    def _select(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        output: str,
    ) -> tuple[type[BaseParser[object, object]], dict[str, Any]]:
        """Return the first parser that handles the output, and its result."""
        resolved_os = resolve_os(os)
        if error := output_error(resolved_os, command, output):
            raise error

        execution_mode, candidate_order, candidates, fallback_on_invalid_result = (
            self._prepare_parse_candidates(os, command)
        )

        if not candidates:
            raise ParserNotFoundError(resolved_os.value.name, command)

        self._log_candidate_order(resolved_os, command, execution_mode, candidate_order)

        attempts: list[str] = []

        for candidate in candidates:
            result, failure_reason = self._try_candidate(
                candidate,
                resolved_os,
                command,
                output,
                fallback_on_invalid_result,
            )
            if failure_reason is None and result is not None:
                return candidate.parser_cls, result
            label = f"{candidate.source}:{candidate.parser_cls.__name__}"
            attempts.append(f"{label} -> {failure_reason or 'no result'}")

        raise ParseError(
            resolved_os.value.name,
            command,
            "no parser candidates produced a valid result. "
            f"Attempted {len(attempts)} candidate(s) in order: " + "; ".join(attempts),
        )


class ParseCallable(Protocol):
    """Callable protocol preserving parse parameter names for type checkers."""

    def __call__(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        output: str,
    ) -> dict[str, Any]:
        """Parse CLI output using positional or keyword arguments."""


class _ParseDispatcher:
    """Descriptor enabling `Muninn.parse(...)` and `mn.parse(...)` usage."""

    def __init__(self, method: str) -> None:
        self._method = method

    def __get__(
        self,
        instance: Muninn | None,
        owner: type[Muninn],
    ) -> ParseCallable:
        if instance is None:

            def parse_via_class(
                os: str | OS | type[OperatingSystem],
                command: str,
                output: str,
            ) -> dict[str, Any]:
                return getattr(owner(), self._method)(os, command, output)

            return parse_via_class

        return getattr(instance, self._method)


class Muninn(MuninnRuntime):
    """User-facing parser engine for local and built-in parsers."""

    parse = _ParseDispatcher("_parse")
    parse_without_nulls = _ParseDispatcher("_parse")
    parse_with_nulls = _ParseDispatcher("_parse_with_nulls")

    def _parse(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        output: str,
    ) -> dict[str, Any]:
        return super().parse(os, command, output)

    def _parse_with_nulls(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        output: str,
    ) -> dict[str, Any]:
        return super().parse_with_nulls(os, command, output)
