from src.ingest.parser import ParseStats, is_noise, parse_event

HOST = "DESKTOP-6QEU3ND"


def raw(event_id, record_id, data):
    return {
        "Event": {
            "System": {
                "EventID": event_id,
                "EventRecordID": record_id,
                "Computer": HOST,
                "TimeCreated": {"#attributes": {"SystemTime": "2026-11-23T09:35:05.5553885Z"}},
            },
            "EventData": data,
        }
    }


def test_process_create():
    e = parse_event(raw(1, 3, {
        "UtcTime": "2026-11-23 08:45:25.924",
        "ProcessGuid": "{34310ace-fd25-6b03-3701-000000000c00}",
        "ProcessId": 248,
        "Image": "C:\\Windows\\Sysmon64.exe",
        "CommandLine": "C:\\Windows\\Sysmon64.exe",
        "User": "NT AUTHORITY\\SYSTEM",
        "IntegrityLevel": "System",
        "Hashes": "MD5=0E7D,SHA256=83D31F2478DC,IMPHASH=5C31",
        "ParentProcessGuid": "{34310ace-f84b-6b03-0b00-000000000c00}",
        "ParentProcessId": 820,
        "ParentImage": "C:\\Windows\\System32\\services.exe",
        "ParentCommandLine": "-",
    }))
    assert e.event_id == 1
    assert e.process_name == "sysmon64.exe"
    assert e.parent_name == "services.exe"
    assert e.parent_key == f"{HOST}|{{34310ace-f84b-6b03-0b00-000000000c00}}"
    assert e.sha256 == "83d31f2478dc"
    assert e.parent_command_line is None  # "-" được đổi thành None
    assert e.ts.isoformat() == "2026-11-23T08:45:25.924000+00:00"


def test_network_connect():
    e = parse_event(raw(3, 174, {
        "UtcTime": "2026-11-23 09:35:04.236",
        "ProcessGuid": "{34310ace-fd78-6b03-3901-000000000c00}",
        "ProcessId": 328,
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "User": "DESKTOP-6QEU3ND\\REM",
        "Protocol": "tcp",
        "Initiated": True,
        "SourceIp": "192.168.150.128",
        "SourcePort": 49774,
        "DestinationIp": "192.168.150.1",
        "DestinationHostname": "-",
        "DestinationPort": 8000,
    }))
    assert e.dst_ip == "192.168.150.1" and e.dst_port == 8000
    assert e.initiated is True
    assert e.dst_hostname is None
    assert e.eid == f"{HOST}:174"
    # Dùng UtcTime (09:35:04), không phải SystemTime (09:35:05)
    assert e.ts.second == 4


def test_registry_event_and_noise():
    e = parse_event(raw(13, 183, {
        "UtcTime": "2026-11-23 09:39:43.771",
        "ProcessGuid": "{34310ace-09df-6b04-eb03-000000000000}",
        "ProcessId": 4,
        "Image": "System",
        "EventType": "SetValue",
        "TargetObject": "HKLM\\System\\CurrentControlSet\\Control\\DeviceClasses\\{0a42}\\FriendlyName",
        "Details": "Tee/Sink-to-Sink Converter",
        "User": "NT AUTHORITY\\SYSTEM",
    }))
    assert e.event_id == 13
    assert e.event_type == "SetValue"
    assert is_noise(e)


def test_run_key_is_not_noise():
    e = parse_event(raw(13, 200, {
        "UtcTime": "2026-11-23 09:41:00.000",
        "ProcessGuid": "{34310ace-0000-6b04-0001-000000000c00}",
        "ProcessId": 1234,
        "Image": "C:\\Windows\\System32\\reg.exe",
        "EventType": "SetValue",
        "TargetObject": "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\LabTest",
        "Details": "notepad.exe",
    }))
    assert not is_noise(e)


def test_unsupported_event_is_skipped():
    stats = ParseStats()
    event = parse_event(raw(5, 10, {"ProcessGuid": "{x}", "ProcessId": 1, "Image": "a.exe"}), stats)
    assert event is None
    assert stats.unsupported[5] == 1