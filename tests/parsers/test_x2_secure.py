"""Edge cases for IOS-XE security command output."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_ROOT = Path(__file__).parent / "iosxe"


def _capture(directory: str) -> str:
    return next((_ROOT / directory).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("directory", "original"),
    [
        ("show_cts_rbacl", "permit tcp dst eq 51060"),
        ("show_cts_keystore", "1 S CTS-passwd-type"),
        ("show_mka_summary", "SAKs Received.............. 4"),
        ("show_system_insecure_profile", "Submode: tls-profile"),
        ("show_macsec_hw", "TenGigabitEthernet1/0/7       :        0"),
        ("show_system_integrity_all_compliance_nonce_1347", "secure_boot: true"),
    ],
)
def test_unreadable_row(directory: str, original: str) -> None:
    """Identify the malformed row even when other entries are readable."""
    output = _capture(directory)
    assert original in output
    with pytest.raises(ParseError, match="unreadable row"):
        Muninn().parse(
            "iosxe",
            directory.replace("_", " "),
            output.replace(original, "unreadable row", 1),
        )


def test_duplicate_receive_channel() -> None:
    """A second receive channel must have its own SCI."""
    output = _capture("show_macsec_interface_HundredGigE1_0_33.5")
    output = output.replace("ECCE1346F9020488", "6CB2AE4A5F050451")
    with pytest.raises(ParseError, match="6CB2AE4A5F050451"):
        Muninn().parse("iosxe", "show macsec interface Hu1/0/33.5", output)


def test_pending_session() -> None:
    """A pending session can have placeholders for the peer and peer count."""
    output = _capture("show_mka_summary").replace(
        "a80c.0dee.d400/001a 2 Secured", "- N/A Pending"
    )
    result = Muninn().parse("iosxe", "show mka summary", output)
    port = result["sessions"]["HundredGigabitEthernet1/0/25.25"]["1172"]
    assert port["status"] == "Pending"
    assert "peer_rx_sci" not in port and "macsec_peers" not in port


def test_trustpoint_alias() -> None:
    """Read a single trustpoint with a different enrollment state."""
    output = _capture("show_crypto_pki_trustpoints_status")
    block = next(part for part in output.split("\n\n") if "Granted" in part)
    result = Muninn().parse(
        "iosxe",
        "show crypto pki trustpoints status",
        block.replace("Granted", "Pending"),
    )
    assert result == Muninn().parse(
        "iosxe",
        "show crypto pki trustpoint status",
        block.replace("Granted", "Pending"),
    )
    assert (
        result["trustpoints"]["PROXY-SIGNING-CA"]["last_enrollment_status"] == "Pending"
    )


@pytest.mark.parametrize("framed", [True, False])
def test_unsupported_drive(*, framed: bool) -> None:
    """The captured unsupported response has no lock status fields."""
    command = "show hw-module usbflash1 security-lock status"
    reply = "DEVICE NOT SUPPORTED\n\n"
    if framed:
        reply = f"sw#{command}\r\n{reply}sw#"
    with pytest.raises(EmptyOutputError):
        Muninn().parse("iosxe", command, reply)


def test_missing_counter() -> None:
    """Omit an unavailable MKPDU counter without losing the other direction."""
    output = _capture("show_mka_summary").replace(
        '"Distributed SAK"..... 4', '"Distributed SAK"..... N/A'
    )
    result = Muninn().parse("iosxe", "show mka summary", output)
    stats = result["global_statistics"]["mkpdu_statistics"]
    assert stats["mkpdus_validated_and_received_breakdown"] == {"distributed_cak": 0}
    assert stats["mkpdus_transmitted_breakdown"]["distributed_sak"] == 1


@pytest.mark.parametrize(
    "directory",
    [
        "show_crypto_key_mypubkey_rsa",
        "show_crypto_pki_certificate_pem",
        "show_crypto_pki_trustpoint_status",
        "show_mka_statistics",
    ],
)
def test_released_parser_tolerance(directory: str) -> None:
    """Additional CLI annotations were skipped in released commands."""
    cmd = directory.replace("_", " ")
    output = _capture(directory)
    decorated = output.replace("\n", "\n% extra CLI annotation\n", 1)
    runtime = Muninn()
    assert runtime.parse("iosxe", cmd, decorated) == runtime.parse("iosxe", cmd, output)


@pytest.mark.parametrize(
    "directory",
    [
        "show_crypto_pki_crls_download",
        "show_hw-module_usbflash1_security-lock_status",
        "show_hw-module_usbflash1_security_status",
        "show_macsec_hw",
        "show_macsec_post",
        "show_mka_summary",
        "show_parser_encrypt_file_status",
        "show_software_authenticity_keys",
    ],
)
def test_command_echo(directory: str) -> None:
    """Command framing and CRLF do not change the report."""
    command = directory.replace("_", " ")
    output = _capture(directory)
    framed = f"sw#{command}\n{output}\nsw#".replace("\n", "\r\n")
    runtime = Muninn()
    assert runtime.parse("iosxe", command, framed) == runtime.parse(
        "iosxe", command, output
    )


def test_empty_interface_columns() -> None:
    """Keep interfaces when the final column is blank."""
    hw = _capture("show_macsec_hw").replace(":        0", ":", 1)
    result = Muninn().parse("iosxe", "show macsec hw", hw)
    assert result["macsec_capable"]["TenGigabitEthernet1/0/6"] == {}
    post = _capture("show_macsec_post")
    assert Muninn().parse("iosxe", "show macsec post", post.replace("NONE", "")) == (
        Muninn().parse("iosxe", "show macsec post", post)
    )


def test_sparse_sgt_columns() -> None:
    """Read wrapped names and distinguish an absent policy from zero clients."""
    output = _capture("show_cts_ap_sgt_info_AP1").replace(": 2", ": N/A")
    output = output.replace(" NO ", "    ", 1).replace(
        "DEFAULT(65535)    NO                     0",
        "LongGroupNameHere(65535)\n    Pending",
    )
    result = Muninn().parse("iosxe", "show cts ap sgt info AP1", output)
    assert "number_of_sgts" not in result
    assert result["sgts"]["0"] == {"name": "UNKNOWN", "clients": 0}
    assert result["sgts"]["65535"] == {
        "name": "LongGroupNameHere",
        "policy_pushed_to_ap": "Pending",
    }


def test_partial_policy() -> None:
    """Omit missing timers and queues while preserving explicit empty queues."""
    output = _capture("show_cts_policy_sgt_30").replace("req: 1000", "req: --")
    output = output.replace("session waiting for installation:\n", "").replace(
        "num_stale_rbacls = 0", "num_stale_rbacls = N/A"
    )
    result = Muninn().parse("iosxe", "show cts policy sgt 30", output)
    assert "rbacl_download_list_req" not in result and "num_stale_rbacls" not in result
    assert "sessions_waiting_for_installation" not in result
    assert result["sessions_waiting_for_uninstallation"] == []


def test_crl_without_schedule() -> None:
    """Keep retry settings when no static schedule is printed."""
    output = (
        _capture("show_crypto_pki_crls_download").replace("root", "--").splitlines()
    )
    result = Muninn().parse(
        "iosxe", "show crypto pki crls download", "\n".join(output[:2] + output[6:])
    )
    assert result["trustpoints"] == []
    assert "static_time_download_entries" not in result
    assert result["retry_time_interval_minutes"] == 30


def test_sparse_mka_session() -> None:
    """Preserve a wrapped interface, policy, and multiword status."""
    output = _capture("show_mka_summary").replace("Sessions... 1", "Sessions... --")
    output = output.replace("Hu1/0/25.25 ", "HundredGigabitEthernet1/0/25.25\n    ")
    output = output.replace("NO NO", "NO").replace(
        "a80c.0dee.d400/001a 2 Secured", "    2 Secured, no peer"
    )
    result = Muninn().parse("iosxe", "show mka summary", output)
    port = result["sessions"]["HundredGigabitEthernet1/0/25.25"]["1172"]
    assert "secured_sessions" not in result
    assert port["policy_name"] == "*DEFAULT POLICY*" and port["inherited"] == "NO"
    assert "key_server" not in port and "peer_rx_sci" not in port
    assert port["status"] == "Secured, no peer" and port["macsec_peers"] == 2


def test_duplicate_missing_mka_counter() -> None:
    """Check duplicate labels even when the first count was unavailable."""
    output = _capture("show_mka_summary").replace(
        "SAKs Received", "SAKs Received.... N/A\nSAKs Received"
    )
    with pytest.raises(ParseError, match="Duplicate MKA counter"):
        Muninn().parse("iosxe", "show mka summary", output)


def test_integrity_placeholders() -> None:
    """Retain unfamiliar states and leave unavailable numbers out."""
    output = _capture("show_system_integrity_all_compliance_nonce_1347")
    output = (
        output.replace("true", "Pending")
        .replace("bivlen: 64", "bivlen: --")
        .replace("Version: 1", "Version: -")
    )
    result = Muninn().parse(
        "iosxe", "show system integrity all compliance nonce 1347", output
    )
    location = result["chassis"]["-1"]["0"]
    assert "version" not in location["signature"]
    assert location["compliance"]["secure_boot"] == "Pending"
    assert "bivlen" not in location["compliance"]


def test_unavailable_register() -> None:
    """Keep each reported register independently."""
    output = _capture("show_system_integrity_all_measurement_nonce_1347").splitlines()
    index = next(i for i, row in enumerate(output) if "PCR0:" in row)
    output[index] = "  PCR0: N/A"
    result = Muninn().parse(
        "iosxe", "show system integrity all measurement nonce 1347", "\n".join(output)
    )
    assert list(result["chassis"]["-1"]["0"]["registers"]) == ["PCR8"]


@pytest.mark.parametrize(
    ("directory", "original", "replacement", "path"),
    [
        (
            "show_software_authenticity_keys",
            "512 bytes",
            "-- bytes",
            "keys 1 modulus_bytes",
        ),
        (
            "show_system_insecure_profile",
            "Total Security Patterns: 82",
            "Total Security Patterns: --",
            "profile_summary total_security_patterns",
        ),
        (
            "show_system_insecure_configuration",
            "Entries Processed: 9",
            "Entries Processed: --",
            "database_summary total_active_entries_processed",
        ),
        (
            "show_cts_policy_sgt_30",
            "sgt_download_disabled_flags: 0x0",
            "sgt_download_disabled_flags: N/A",
            "sgt_download_disabled_flags",
        ),
        ("show_cts_keystore", "S CTS-password", "S", "records 0 name"),
        (
            "show_cts_ha_sync-status",
            "CTS policy sync to standby is complete or not started.",
            "",
            "policy_sync",
        ),
        (
            "show_cts_provisioning_queue",
            "YES >>>>>>>",
            "not set >>>>>>>",
            "servers 10.77.128.95 Radius provisioned",
        ),
        ("show_cts_rbacl", "stale  = FALSE", "stale  = -", "rbacls TCP_51005-01 stale"),
        (
            "show_hw-module_usbflash1_security_status",
            "USB Not Present",
            "",
            "switches 1 usb_authentication_status",
        ),
    ],
)
def test_partial_status(
    directory: str, original: str, replacement: str, path: str
) -> None:
    """A missing status leaves its record and subsequent rows intact."""
    output = _capture(directory)
    assert original in output
    result = Muninn().parse(
        "iosxe", directory.replace("_", " "), output.replace(original, replacement, 1)
    )
    *keys, field = path.split()
    for key in keys:
        result = result[key]
    assert field not in result


def test_mka_blank_interior_columns() -> None:
    """A blank inherited flag or peer count must not shift adjacent values."""
    output = _capture("show_mka_summary").replace("NO NO", "   YES")
    output = output.replace("2 Secured", "  Idle")
    port = Muninn().parse("iosxe", "show mka summary", output)["sessions"][
        "HundredGigabitEthernet1/0/25.25"
    ]["1172"]
    assert "inherited" not in port and port["key_server"] == "YES"
    assert "macsec_peers" not in port and port["status"] == "Idle"


def test_duplicate_compliance_register() -> None:
    """A placeholder still identifies a register."""
    output = _capture("show_system_integrity_all_compliance_nonce_1347")
    output = output.replace("pcr0.disabled: false", "pcr8.disabled: --")
    with pytest.raises(ParseError, match="Duplicate register"):
        Muninn().parse(
            "iosxe", "show system integrity all compliance nonce 1347", output
        )


def test_profile_without_submode_database() -> None:
    """Keep the profile if the separate submode database is absent."""
    output = _capture("show_system_insecure_profile").split(
        "INSECURE CLI SUBMODE DATABASE"
    )[0]
    result = Muninn().parse("iosxe", "show system insecure profile", output)
    assert "submode_database" not in result
    assert result["profile_summary"]["total_security_patterns"] == 82


def test_mka_without_status() -> None:
    """A CKN following an empty status stays in the final column."""
    output = _capture("show_mka_summary").replace("2 Secured", "2        ")
    result = Muninn().parse("iosxe", "show mka summary", output)
    port = result["sessions"]["HundredGigabitEthernet1/0/25.25"]["1172"]
    assert "status" not in port and port["ckn"] == output.splitlines()[9].split()[-1]
