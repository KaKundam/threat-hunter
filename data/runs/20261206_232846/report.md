# Báo cáo Threat Hunting tự động

- Log: `data\raw\sysmon_test.jsonl`
- Thời điểm chạy: 2026-12-06 23:29:01
- Mô hình: `gemini-3.5-flash-lite`
- Số seed đáng ngờ được thẩm định: 2
- Số sự kiện đã nạp vào đồ thị: 882
- Token đã dùng: 10024 vào / 2497 ra

## Tổng hợp

| # | Seed | Điểm | Kết luận | ATT&CK | Số luật |
|---|---|---|---|---|---|
| 1 | updater.exe | 10 | MALICIOUS (high) | T1036.003, T1059.001, T1105 | 2 |
| 2 | reg.exe | 4 | MALICIOUS (high) | T1547.001 | 0 |

## #1 updater.exe

Điểm seed: **10**. Dấu hiệu khiến tiến trình được chọn:

- [risky_location] chạy từ thư mục Temp
- [renamed_copy] cùng sha256 với powershell.exe hợp lệ nhưng mang tên khác
- [network_from_risky_location] có 1 kết nối mạng

**Kết luận: MALICIOUS** (độ tin cậy: high)

Tiến trình P6 (updater.exe) thực chất là một bản sao được đổi tên của powershell.exe chạy từ thư mục Temp. Nó đã thực hiện lệnh tải xuống tài nguyên qua mạng và tạo ra các tệp chính sách của PowerShell để thực thi tập lệnh.

Chuỗi hành vi:

1. P5 khởi chạy tiến trình con P6 từ thư mục Temp với tên tệp đã bị đổi tên thành updater.exe.
2. P6 thực thi dòng lệnh chứa script Invoke-WebRequest kết nối đến địa chỉ IP 192.168.150.1.
3. P6 tạo tệp chính sách tạm thời __PSScriptPolicyTest_2iwbynwv.jcn.ps1 và thực hiện kết nối mạng TCP tới cổng 8000.

Giải thích lành tính có thể có:

- Quá trình này có thể do một tập lệnh quản trị cũ hoặc nhà phát triển đang kiểm thử công cụ cập nhật tự tạo dựa trên PowerShell.

Kỹ thuật MITRE ATT&CK:

- **T1036.003** Masquerading: Rename System Utilities: P6 (updater.exe) có cùng mã băm sha256 với powershell.exe nhưng chạy từ thư mục AppData ating emp.
- **T1059.001** Command and Scripting Interpreter: PowerShell: P6 sử dụng dòng lệnh powershell để chạy lệnh Invoke-WebRequest.
- **T1105** Ingress Tool Transfer: P6 thực hiện kết nối ra ngoài để tải xuống nội dung từ địa chỉ 192.168.150.1:8000.

IoC (✓ = có trong dữ liệu, ✗ = không có trong dữ liệu; "chung" = không đặc trưng, không dùng làm điều kiện duy nhất):

- ✓ process_image: `C:\Users\REM\AppData\Local\Temp\updater.exe` (P6)
- ✓ command_line: `"C:\Users\REM\AppData\Local\Temp\updater.exe" -c "Invoke-WebRequest http://192.168.150.1:8000 -UseBasicParsing \| Out-Null"` (P6)
- ✓ sha256: `b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4` (P6) (chung)
- ✓ ip: `192.168.150.1` (P6)

Cảnh báo:

- IoC không đặc trưng (hash dùng chung với tiến trình hợp lệ/khác tên): sha256 = b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4
- IoC không đặc trưng (hash dùng chung với tiến trình hợp lệ/khác tên): sha256 = b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4

Luật Sigma 1 (pySigma: hợp lệ; chưa backtest):

```yaml
title: Renamed PowerShell Execution from User-Writable Temp Directory
id: ee22b36f-bfca-4681-b12a-7be42300bfd8
status: experimental
description: Detects execution of a renamed PowerShell binary running from a user-writable temporary directory, indicated by matching file hash and suspicious command line arguments. (Auto-generated from a behaviour chain. Process P6 (updater.exe) was identified in fact F1 as a renamed copy of powershell.exe running out of a user-writable directory (F2), performing masquerading and script execution.)
author: threat-hunter (auto-generated)
date: 2026/12/06
tags:
- attack.t1036.003
- attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Hashes|contains: SHA256=b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4
    Image|contains: \AppData\Local\Temp\
  filter:
    Image|endswith: \powershell.exe
  condition: selection and not filter
falsepositives:
- Legitimate administrative scripts executed from temp folders using standard tooling.
level: high
```

Luật Sigma 2 (pySigma: hợp lệ; chưa backtest):

```yaml
title: Suspicious PowerShell Ingress Tool Transfer Connection
id: c40d8a4a-b40b-4b5c-9f1a-3f8ae6909c2a
status: experimental
description: Detects script interpreter processes establishing network connections to internal or untrusted IP addresses for ingress tool transfer. (Auto-generated from a behaviour chain. Process P6 executed an Invoke-WebRequest command connecting to an external IP address on port 8000 to perform ingress tool transfer.)
author: threat-hunter (auto-generated)
date: 2026/12/06
tags:
- attack.t1105
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    Image|contains: \AppData\Local\Temp\
    DestinationPort: '8000'
  condition: selection
falsepositives:
- Development or testing activities involving local web servers on port 8000.
level: medium
```

## #2 reg.exe

Điểm seed: **4**. Dấu hiệu khiến tiến trình được chọn:

- [persistence_by_lolbin] ghi khóa duy trì quyền truy cập ...-2346498780-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabTest

**Kết luận: MALICIOUS** (độ tin cậy: high)

Tiến trình powershell.exe đã khởi chạy reg.exe để thiết lập một khóa Run registry (Run key persistence). Hành vi này nhằm mục đích tự động khởi chạy ứng dụng notepad.exe mỗi khi người dùng đăng nhập vào hệ thống.

Chuỗi hành vi:

1. P5 khởi chạy tiến trình con P6 với lệnh thao tác registry.
2. P6 (reg.exe) thực hiện thêm giá trị vào khóa Run trong registry để tạo cơ chế duy trì quyền truy cập.

Giải thích lành tính có thể có:

- Quản trị viên hệ thống có thể tạo khóa Run hợp pháp để tự động khởi chạy các ứng dụng thiết yếu khi người dùng đăng nhập.

Kỹ thuật MITRE ATT&CK:

- **T1547.001** Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder: P6 thực hiện thêm giá trị LabTest trỏ tới notepad.exe vào nhánh HKCU\Software\Microsoft\Windows\CurrentVersion\Run.

IoC (✓ = có trong dữ liệu, ✗ = không có trong dữ liệu; "chung" = không đặc trưng, không dùng làm điều kiện duy nhất):

- ✓ command_line: `"C:\Windows\system32\reg.exe" add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabTest /t REG_SZ /d notepad.exe /f` (P6)
- ✓ registry_key: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (P6)
- ✓ registry_value: `LabTest` (P6)

Không sinh được luật: không sinh được luật hợp lệ

## Giới hạn cần nhớ

- Seed chỉ được chọn bởi các dấu hiệu đã lập trình sẵn; tấn công không có dấu hiệu đó sẽ không được phát hiện.
- Kết luận do mô hình ngôn ngữ đưa ra và có thể sai; IoC đã được đối chiếu với dữ liệu nhưng cần người kiểm tra.
- Luật Sigma chỉ được kiểm tra cú pháp; hãy backtest trên log lành tính trước khi triển khai.
