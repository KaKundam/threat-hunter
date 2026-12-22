from src.hunt.knowledge import (
    binary_name,
    is_known_benign_artifact,
    is_legit_system_binary,
    system_name_outside_system_dir,
    user_writable_location,
)


def test_legit_system_binary_requires_standard_path():
    assert is_legit_system_binary(r"C:\Windows\System32\reg.exe")
    assert is_legit_system_binary(r"c:\windows\system32\windowspowershell\v1.0\powershell.exe")
    assert is_legit_system_binary(r"C:\Windows\explorer.exe")
    assert not is_legit_system_binary(r"C:\Users\REM\AppData\Local\Temp\powershell.exe")
    assert not is_legit_system_binary(r"C:\Users\REM\AppData\Local\Temp\updater.exe")
    assert not is_legit_system_binary(None)


def test_system_name_outside_system_dir():
    assert system_name_outside_system_dir(r"C:\Users\REM\AppData\Local\Temp\svchost.exe")
    assert not system_name_outside_system_dir(r"C:\Windows\System32\svchost.exe")
    assert not system_name_outside_system_dir(r"C:\Users\REM\AppData\Local\Temp\updater.exe")


def test_user_writable_location_flags_only_strong_locations():
    assert user_writable_location(r"C:\Users\REM\AppData\Local\Temp\x.exe") == "Temp"
    assert user_writable_location(r"C:\Windows\Temp\x.exe") == "Temp"
    assert user_writable_location(r"C:\Users\REM\Downloads\x.exe") == "Downloads"
    # legitimate software installed in AppData is not flagged
    assert user_writable_location(
        r"C:\Users\REM\AppData\Local\Microsoft\OneDrive\OneDrive.exe") is None


def test_known_benign_artifact():
    assert is_known_benign_artifact(
        r"C:\Users\REM\AppData\Local\Temp\__PSScriptPolicyTest_2iwbynwv.jcn.ps1")
    assert not is_known_benign_artifact(r"C:\Users\REM\AppData\Local\Temp\payload.ps1")


def test_binary_name_handles_sigma_patterns():
    assert binary_name("*\\PowerShell.exe") == "powershell.exe"
    assert binary_name("PowerShell.EXE") == "powershell.exe"
    assert binary_name("\\reg.exe") == "reg.exe"
