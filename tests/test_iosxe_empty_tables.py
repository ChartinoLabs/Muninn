"""Empty IOS-XE routing tables and inactive processes."""

import time

import pytest

from muninn import EmptyOutputError, Muninn


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        (
            "show ip route isis",
            "Codes: L - local, C - connected\n       i - IS-IS\n\n"
            "Gateway of last resort is not set",
        ),
        (
            "show ip route vrf BLUE",
            "Routing Table: BLUE\nGateway of last resort is not set",
        ),
        (
            "show ip bgp",
            "Network          Next Hop            Metric LocPrf Weight Path",
        ),
        ("show bgp vpnv6 unicast vrf BLUE summary", "% Unknown VRF"),
        ("show bgp vpnv6 unicast vrf BLUE summary", "% BGP not active"),
        (
            "show bgp vpnv6 unicast vrf BLUE summary",
            "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd",
        ),
        (
            "show ip arp vrf BLUE",
            "Protocol Address Age (min) Hardware Addr Type Interface\n"
            "<redacted>\n<redacted>",
        ),
        ("show bgp all detail", "% BGP not running"),
        ("show isis database", "% IS-IS not running"),
    ],
)
def test_empty_table(command: str, reply: str) -> None:
    """Header-only tables have no observations."""
    with pytest.raises(EmptyOutputError):
        Muninn().parse("ios-xe", command, reply)


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        ("show controllers ethernet-controller", "Transmit Gi1/0/1 Receive"),
        (
            "show controllers ethernet-controller Gi1/0/1",
            "Transmit Gi1/0/1 Receive\nLAST UPDATE 10 msecs AGO",
        ),
        (
            "show switch",
            "Switch/Stack Mac Address : 0000.0000.0000 - Local Mac Address\n"
            "Mac persistency wait time: Indefinite\n"
            "H/W Current\n"
            "Switch# Role Mac Address Priority Version State\n"
            "-----",
        ),
        (
            "show module",
            "Switch Ports Model Serial No. MAC address Hw Ver. Sw Ver.\n"
            "--- --- --- --- --- --- ---",
        ),
        (
            "show module",
            "Chassis Type: C9606R\n"
            "Mod Ports Card Type Model Serial No.\n"
            "---+---+---+---+---",
        ),
        (
            "show environment all",
            "Sensor List: Environmental Monitoring\n"
            "Sensor Location State Reading Range(min-max)\n"
            "Switch FAN Speed State Airflow direction\n"
            "---\n"
            "SW PID Serial# Status Sys Pwr PoE Pwr Watts\n"
            "--- --- --- --- --- --- ---",
        ),
        (
            "show stackwise-virtual",
            "Stackwise Virtual Configuration:\n"
            "-----\n"
            "Switch Stackwise Virtual Link Ports\n"
            "---- ---- ----",
        ),
        ("show stackwise-virtual", "% Stackwise Virtual is not active"),
        (
            "show power inline",
            "Interface Admin Oper Power Device Class Max\n"
            "(Watts)\n"
            "--- --- --- --- --- --- ---",
        ),
        ("show power inline", "% Power inline is not running"),
        (
            "show power inline",
            "Module Available Used Remaining\n(Watts) (Watts) (Watts)\n--- --- --- ---",
        ),
        ("show platform software audit summary", "AUDIT LOG ON ACTIVE\n----"),
        ("show environment all", "show environment all\nSwitch FAN Speed State\n---"),
        (
            "show environment all",
            "Sensor List:  Environmental Monitoring\nSensor  Location  State  Reading",
        ),
    ],
)
def test_empty_catalyst_table(command: str, reply: str) -> None:
    """Do not learn empty inventory or counter blocks."""
    with pytest.raises(EmptyOutputError):
        Muninn().parse("ios-xe", command, reply)


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        ("show switch", "Switch/Stack Mac Address : x" + " " * 20000 + "x"),
        (
            "show environment all",
            "Sensor List: Environmental Monitoring\nx  1  " + "y  1  " * 3000 + "z",
        ),
    ],
)
def test_long_lines_parse_quickly(command: str, reply: str) -> None:
    """A long malformed line doesn't make the header or row patterns backtrack."""
    start = time.perf_counter()
    with pytest.raises(Exception):  # noqa: B017, PT011 - only the time matters
        Muninn().parse("ios-xe", command, reply)
    assert time.perf_counter() - start < 1


def test_environment_long_spaces() -> None:
    """Skip a blank line and a malformed supply with an oversized column gap."""
    spaces = " " * 20_000
    reply = f"{spaces}\n7A  LAB  DEMO  OK{spaces}x\n7B  Not Present"
    runtime = Muninn()
    start = time.perf_counter()
    result = runtime.parse("ios-xe", "show environment all", reply)
    assert time.perf_counter() - start < 1
    assert result["switches"]["7"]["power_supplies"] == {"B": {"status": "not present"}}
