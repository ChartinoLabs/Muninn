"""Edge cases for SR OS service, port, and CPU tables."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError
from muninn.runtime import Muninn

_FIXTURES = Path(__file__).with_name("nokia_sros")


def _output(directory: str) -> str:
    return next((_FIXTURES / directory).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("directory", "marker"),
    [
        ("show_lag_port", "1/1/16"),
        ("show_port_description", "1/1/2 "),
        ("show_service_id_24731_sap", "lag-54:950"),
        ("show_service_id_24731_sap", "SAP(Summary)"),
        ("show_service_id_24731_sap", "Number of SAPs"),
        ("show_service_id_1099_base", "sdp:4:1099"),
        ("show_service_id_1099_base", "(Not Specified)"),
        ("show_service_id_1_interface", "10.42.255.73"),
        ("show_service_sdp", "10.10.10.1 "),
        ("show_service_service-name-using", "OLD_M PUB UNION"),
        ("show_service_service-name-using", "Matching Services"),
        ("show_service_service-using", "testservice1"),
        ("show_system_cpu", "BGP PE-CE"),
    ],
)
def test_invalid_or_duplicate_row(runtime: Muninn, directory: str, marker: str) -> None:
    """A damaged or repeated row must identify itself in the error."""
    output = _output(directory)
    row = next(line for line in output.splitlines() if marker in line)
    command = directory.replace("_", " ")
    for extra in ("junk/row junk", row):
        with pytest.raises(ParseError) as error:
            runtime.parse("nokia_sros", command, output.replace(row, f"{row}\n{extra}"))
        assert extra.strip() in str(error.value)


def test_sap_state_and_filters(runtime: Muninn) -> None:
    """Preserve unfamiliar states and populated filters on the service ID form."""
    output = _output("show_service_id_24731_sap")
    output = output.replace("Down", "Pending").replace("none", "ip4", 1)
    result = runtime.parse("nokia_sros", "show service id 24731 sap", output)
    assert result["service_id"] == "24731"
    assert result["number_of_saps"] == 1
    sap = result["saps"]["lag-54:950"]
    assert sap["oper_state"] == "Pending"
    assert sap["ingress_filter"] == "ip4"
    assert "egress_filter" not in sap


def test_sdp_without_mtu(runtime: Muninn) -> None:
    """A missing MTU must remain distinct from a printed zero."""
    output = _output("show_service_sdp").replace("9170", "N/A")
    sdp = runtime.parse("nokia_sros", "show service sdp", output)["sdps"]["1"]
    assert sdp["admin_mtu"] == 0
    assert "oper_mtu" not in sdp


def test_service_without_points(runtime: Muninn) -> None:
    """Omit an absent points table and retain punctuation in the description."""
    output = _output("show_service_id_1099_base").split("Service Access &")[0]
    output = output.replace("this_is_a_description", "Customer  Site: West")
    service = runtime.parse("nokia_sros", "show service id 1099 base", output)
    assert "points" not in service
    assert service["description"] == "Customer  Site: West"


def test_incomplete_sdp_row(runtime: Muninn) -> None:
    """A missing signaling column cannot turn the far end into an admin state."""
    output = _output("show_service_sdp").replace("TLDP", "", 1)
    with pytest.raises(ParseError, match="192.168.0.1"):
        runtime.parse("nokia_sros", "show service sdp", output)


def test_prompts_and_empty_port_description(runtime: Muninn) -> None:
    """Keep a port with no description between the command echo and prompt."""
    output = _output("show_port_description").replace("some_gig1_test", "")
    output = f"*A:sr# show port description\n{output}\nA:sr#".replace("\n", "\r\n")
    ports = runtime.parse("nokia_sros", "show port description", output)
    assert ports["1/1/1"] == {"slot": "1"}
    assert ports["1/1/2"]["description"] == "some2_gig1_test"


def test_lag_blank_columns(runtime: Muninn) -> None:
    """Keep priority and subgroup aligned on sparse LAG members."""
    output = _output("show_lag_port").replace("-      32768", "       32768", 1)
    output = output.replace("active   down          2", "active   pending          2")
    ports = runtime.parse("nokia_sros", "show lag port", output)["5"]["ports"]
    assert ports["1/1/15"]["priority"] == 32768
    assert ports["1/1/16"]["sub_group"] == "2"
    assert "primary" not in ports["1/1/16"]


def test_sparse_sap(runtime: Muninn) -> None:
    """Omit placeholder QoS and a blank filter independently."""
    output = _output("show_service_id_24731_sap").replace("1     none", "-         ", 1)
    sap = runtime.parse("nokia_sros", "show service id 24731 sap", output)["saps"][
        "lag-54:950"
    ]
    assert "ingress_qos" not in sap and "ingress_filter" not in sap
    assert sap["egress_qos"] == "1"


def test_blank_point_mtu(runtime: Muninn) -> None:
    """Preserve the operational MTU when the administrative MTU is blank."""
    output = _output("show_service_id_1099_base").replace("9212", "    ", 1)
    point = runtime.parse("nokia_sros", "show service id 1099 base", output)["points"][
        "sap:1/1/6:100"
    ]
    assert "admin_mtu" not in point and point["oper_mtu"] == 9212


def test_sparse_sdp(runtime: Muninn) -> None:
    """Keep signaling and states in their columns."""
    output = (
        _output("show_service_sdp").replace("n/a", "   ", 1).replace("Down", "Idle")
    )
    sdps = runtime.parse("nokia_sros", "show service sdp", output)["sdps"]
    assert "lsp" not in sdps["1"] and sdps["1"]["signaling"] == "TLDP"
    assert "far_end" not in sdps["2000"] and sdps["2000"]["oper_state"] == "Idle"


def test_full_width_interface(runtime: Muninn) -> None:
    """Separate a full name from Adm and omit missing prefix and IPv6 states."""
    output = _output("show_service_id_1_interface")
    output = output.replace("Gigaesat-1/1/5:7".ljust(33), "x" * 33)
    output = output.replace("Up/Up", "Idle/N/A").replace("PREFERRED", "", 1)
    entry = runtime.parse("nokia_sros", "show service id 1 interface", output)[
        "interfaces"
    ]["x" * 33]
    assert entry["admin_state"] == "Up" and entry["oper_state_v4"] == "Idle"
    assert "oper_state_v6" not in entry
    assert entry["ip_addresses"]["fe80:a8:2:90::8d5/126"] == {}


def test_missing_interface_columns(runtime: Muninn) -> None:
    """Keep the last word of the name and the SAP in their own columns."""
    output = _output("show_service_id_1_interface")
    output = output.replace("Gigaesat-1/1/5:7".ljust(33), "Site A".ljust(33))
    output = output.replace("Up        Up/Up", "          Up/Up").replace("IES", "   ")
    entry = runtime.parse("nokia_sros", "show service id 1 interface", output)[
        "interfaces"
    ]["Site A"]
    assert "admin_state" not in entry and "type" not in entry
    assert entry["port_sap_id"] == "esat-1/1/5:7.0"


def test_bad_address_rows(runtime: Muninn) -> None:
    """Reject repeated empty rows and malformed prefixes."""
    output = (
        _FIXTURES / "show_service_id_1_interface/002_spaced_names/input.txt"
    ).read_text()
    empty = next(line for line in output.splitlines() if line.startswith("   -"))
    for extra in (empty, "   dead/64   PREFERRED"):
        with pytest.raises(ParseError) as error:
            runtime.parse(
                "nokia_sros",
                "show service id 1 interface",
                output.replace(empty, extra + "\n" + empty),
            )
        assert extra.strip() in str(error.value)


def test_service_name_columns(runtime: Muninn) -> None:
    """Handle both empty and full-width service names."""
    output = _output("show_service_service-name-using")
    output = output.replace("OLD_M PUB UNION", " " * 15).replace(
        "LLC:3293".ljust(62), "x" * 62
    )
    services = runtime.parse("nokia_sros", "show service service-name-using", output)[
        "services"
    ]
    assert services["1041"] == {"type": "Ies"}
    assert services["1246"] == {"type": "Vprn", "service_name": "x" * 62}


@pytest.mark.parametrize("customer", ["-", ""])
def test_missing_customer(runtime: Muninn, customer: str) -> None:
    """Preserve the service name when the customer column is empty."""
    output = _output("show_service_service-using").replace(
        "4020       ", customer.ljust(11), 1
    )
    service = runtime.parse("nokia_sros", "show service service-using", output)[
        "services"
    ]["24728"]
    assert "customer_id" not in service and service["service_name"] == "testservice1"


def test_sparse_cpu(runtime: Muninn) -> None:
    """Keep capacity separate from usage and omit missing measurements."""
    output = _output("show_system_cpu").split("Busiest Core")[0]
    output = output.replace("189", "N/A").replace("0.01%", "     ", 1)
    output = output.replace("~0.00%          ~0.00%", "~0.00%          -", 1)
    result = runtime.parse("nokia_sros", "show system cpu", output)
    assert "busiest_core_utilization" not in result
    assert result["tasks"]["BFD"] == {"capacity_usage_percent": 0.01}
    assert "capacity_usage_percent" not in result["tasks"]["BGP"]
