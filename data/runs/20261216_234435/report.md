# Báo cáo Threat Hunting tự động

- Log: `data\raw\sysmon_test.jsonl`
- Thời điểm chạy: 2026-12-16 23:45:50
- Mô hình: `gemini-3.1-flash-lite`
- Số seed đáng ngờ được thẩm định: 2
- Token đã dùng: 17263 vào / 3926 ra

## Tổng hợp

| # | Seed | Điểm | Kết luận | ATT&CK | Luật đơn | Luật phối hợp |
|---|---|---|---|---|---|---|
| 1 | updater.exe | 10 | MALICIOUS (high) | T1036.003, T1105, T1027 | 2 | 1 |
| 2 | reg.exe | 4 | MALICIOUS (high) | T1547.001 | 1 | 0 |

## #1 updater.exe

Điểm seed: **10**. Dấu hiệu khiến tiến trình được chọn:

- [risky_location] chạy từ thư mục Temp
- [renamed_copy] cùng sha256 với powershell.exe hợp lệ nhưng mang tên khác
- [network_from_risky_location] có 1 kết nối mạng

**Kết luận: MALICIOUS** (độ tin cậy: high)

Process updater.exe (P6) được phát hiện là một bản sao đã đổi tên của powershell.exe chạy từ thư mục Temp. Nó sử dụng PowerShell để thực hiện một kết nối mạng ra địa chỉ IP nội bộ, gợi ý hành vi tải xuống hoặc tương tác với máy chủ C2.

Chuỗi hành vi:

1. P5 chạy lệnh PowerShell từ Desktop của người dùng.
2. P5 khởi chạy P6 (updater.exe), thực chất là một bản sao của powershell.exe từ thư mục Temp.
3. P6 thực thi lệnh PowerShell để kết nối tới 192.168.150.1 nhằm tải xuống nội dung từ web.

Giải thích lành tính có thể có:

- Các quản trị viên hệ thống đôi khi sao chép các tệp thực thi hệ thống để thực hiện các công việc bảo trì tự động.

Kỹ thuật MITRE ATT&CK:

- **T1036.003** Masquerading: Rename System Utilities: P6 (updater.exe) có cùng sha256 với P5 (powershell.exe) nhưng chạy từ thư mục Temp.
- **T1105** Ingress Tool Transfer: P6 thực hiện kết nối mạng tới 192.168.150.1 qua cổng 8000 bằng câu lệnh Invoke-WebRequest.
- **T1027** Obfuscated Files or Information: Sử dụng tệp tin thực thi được đổi tên và đặt trong thư mục Temp để thực hiện lệnh độc hại.

IoC (✓ = có trong dữ liệu, ✗ = không có trong dữ liệu; "chung" = không đặc trưng, không dùng làm điều kiện duy nhất):

- ✓ file_path: `C:\Users\REM\AppData\Local\Temp\updater.exe` (P6)
- ✓ command_line: `"C:\Users\REM\AppData\Local\Temp\updater.exe" -c "Invoke-WebRequest http://192.168.150.1:8000 -UseBasicParsing \| Out-Null"` (P6)
- ✓ ip: `192.168.150.1` (P6)

Luật Sigma 1 (pySigma: hợp lệ; chưa backtest):

```yaml
title: Renamed System Binary Execution from Temp Folder
id: 4777a77f-a818-45f8-9df4-d570f007c00a
status: experimental
description: Detects execution of a binary with the hash of a legitimate system tool running from a user-writable temporary directory. (Auto-generated from a behaviour chain. P6 is a renamed copy of powershell.exe (F1) running from a user-writable Temp directory (F2), which is indicative of masquerading.)
author: threat-hunter (auto-generated)
date: 2026/12/16
tags:
- attack.t1036.003
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Hashes|contains: SHA256=b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4
    Image|contains: \Temp\
  filter:
    Image|endswith: \powershell.exe
  condition: selection and not filter
falsepositives:
- Legitimate software installers that bundle renamed system binaries.
level: high
```

Luật Sigma 2 (pySigma: hợp lệ; chưa backtest):

```yaml
title: Suspicious PowerShell Execution from Temp
id: a5d0a81c-9423-4ee1-b77c-462d5bd92787
status: experimental
description: Detects instances where a process executes a command line containing web request patterns from a temporary directory. (Auto-generated from a behaviour chain. P6 exhibits malicious ingress tool transfer (F1) by invoking web requests from a temporary folder path.)
author: threat-hunter (auto-generated)
date: 2026/12/16
tags:
- attack.t1105
- attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|contains: \Temp\
    CommandLine|contains|all:
    - Invoke-WebRequest
    - -UseBasicParsing
  condition: selection
falsepositives:
- Automated scripts or installers running from temp directories that utilize web requests.
level: medium
```

Luật phối hợp 1 (pySigma: hợp lệ; chưa backtest). Gồm các luật cơ sở (mỗi bước một luật) và luật `correlation` ghép chúng theo thứ tự, cùng một tiến trình, trong một khoảng thời gian:

```yaml
title: 'Renamed PowerShell Executable from Temp Directory Initiating Network Connection - step 1: Process creation from temporary folder with PowerShell hash'
id: 0548388e-f169-4f3a-b977-56a61a8f2e02
name: renamed_powershell_executable_from_temp__de2305_step1
status: experimental
description: Step 1 of a correlation chain; not meant to alert on its own.
author: threat-hunter (auto-generated)
date: 2026/12/16
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|contains: \AppData\Local\Temp\
    Hashes|contains: b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4
  condition: selection
falsepositives:
- Matches normal activity on its own; only the chain is meaningful
level: informational
---
title: 'Renamed PowerShell Executable from Temp Directory Initiating Network Connection - step 2: Anchor process initiates network connection'
id: 6fbe54bf-7670-4467-84bb-4abbf5f41209
name: renamed_powershell_executable_from_temp__de2305_step2
status: experimental
description: Step 2 of a correlation chain; not meant to alert on its own.
author: threat-hunter (auto-generated)
date: 2026/12/16
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    Initiated: 'true'
  condition: selection
falsepositives:
- Matches normal activity on its own; only the chain is meaningful
level: informational
---
title: Renamed PowerShell Executable from Temp Directory Initiating Network Connection
id: 14dabc22-f475-45a8-9c1c-c339915fd72c
name: renamed_powershell_executable_from_temp__de2305_chain
status: experimental
description: Detects a process running from a temporary directory with the same hash as PowerShell, which subsequently initiates an outbound network connection. (Auto-generated correlation rule. P6 is a renamed copy of PowerShell (F1) executing from a user-writable Temp folder (F2). The combination of masquerading a system binary and performing an external network connection is indicative of a malicious stage-downloading activity.)
author: threat-hunter (auto-generated)
date: 2026/12/16
tags:
- attack.t1036.003
- attack.t1105
- attack.t1027
correlation:
  type: temporal_ordered
  rules:
  - renamed_powershell_executable_from_temp__de2305_step1
  - renamed_powershell_executable_from_temp__de2305_step2
  group-by:
  - ProcessGuid
  timespan: 5m
falsepositives:
- Legitimate software using bundled PowerShell modules for updates or maintenance tasks.
level: high
```

## #2 reg.exe

Điểm seed: **4**. Dấu hiệu khiến tiến trình được chọn:

- [persistence_by_lolbin] ghi khóa duy trì quyền truy cập ...-2346498780-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabTest

**Kết luận: MALICIOUS** (độ tin cậy: high)

Tiến trình P6 thực hiện hành động thêm khóa registry vào thư mục Run của người dùng để duy trì sự hiện diện. Hành động này được thực hiện thông qua PowerShell, cho thấy dấu hiệu của việc cài đặt persistence trái phép.

Chuỗi hành vi:

1. P4 (explorer.exe) khởi chạy P5 (powershell.exe).
2. P5 (powershell.exe) thực thi lệnh gọi P6 (reg.exe).
3. P6 (reg.exe) thực hiện sửa đổi registry để thiết lập cơ chế tự khởi chạy (persistence) cho notepad.exe.

Giải thích lành tính có thể có:

- Người dùng có thể đang tự thực hiện cấu hình khởi động cho các ứng dụng tùy chỉnh hoặc công cụ kiểm thử.

Kỹ thuật MITRE ATT&CK:

- **T1547.001** Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder: P6 thực hiện lệnh thêm giá trị 'LabTest' vào registry key 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' để thực thi 'notepad.exe' khi người dùng đăng nhập.

IoC (✓ = có trong dữ liệu, ✗ = không có trong dữ liệu; "chung" = không đặc trưng, không dùng làm điều kiện duy nhất):

- ✓ registry_key: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (P6)
- ✓ command_line: `"C:\Windows\system32\reg.exe" add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabTest /t REG_SZ /d notepad.exe /f` (P6)

Luật Sigma 1 (pySigma: hợp lệ; chưa backtest):

```yaml
title: Persistence via Registry Run Keys Modification
id: 94958699-a81b-4542-bcb4-da5df672cd8e
status: experimental
description: Detects the modification of user-level registry Run keys using reg.exe, which is a common technique for establishing persistence. (Auto-generated from a behaviour chain. The rule monitors registry write operations to Run keys performed by reg.exe (P6). This technique allows an attacker to ensure malicious code runs automatically upon user login.)
author: threat-hunter (auto-generated)
date: 2026/12/16
tags:
- attack.t1547.001
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject|contains: \Software\Microsoft\Windows\CurrentVersion\Run\
    Image|endswith: \reg.exe
  condition: selection
falsepositives:
- Legitimate software installers that register an autostart entry for the current user during installation.
level: medium
```

Không sinh được luật phối hợp: không sinh được luật phối hợp hợp lệ

Lý do các luật phối hợp bị từ chối khi sinh:

- chain 1 (Suspicious Persistence via Registry Run Key by PowerShell): bước 3: anchor_child chỉ dùng được với process_creation

## Giới hạn cần nhớ

- Seed chỉ được chọn bởi các dấu hiệu đã lập trình sẵn; tấn công không có dấu hiệu đó sẽ không được phát hiện.
- Kết luận do mô hình ngôn ngữ đưa ra và có thể sai; IoC đã được đối chiếu với dữ liệu nhưng cần người kiểm tra.
- Luật Sigma (đơn và phối hợp) chỉ được kiểm tra cú pháp; hãy backtest trên log lành tính trước khi triển khai.
- Luật phối hợp chỉ có ý nghĩa khi hệ thống phát hiện đích hỗ trợ correlation của Sigma; mô hình chuỗi ở đây chỉ gồm các sự kiện của MỘT tiến trình neo hoặc tiến trình con trực tiếp của nó.
