# Kết quả đánh giá

- Thời điểm: 2026-12-18 00:24:55 | mô hình: `gemini-3.1-flash-lite`
- Ngưỡng seed: 4 điểm | log lành tính tách riêng: 1 file

## Theo kịch bản

| Kịch bản | Kỹ thuật | Sự kiện | Seed | Tìm thấy seed tấn công | Kết luận | Đúng kết luận | ATT&CK đúng | ATT&CK (mức cha) | Báo động giả | Số luật |
|---|---|---|---|---|---|---|---|---|---|---|
| s1_renamed_powershell | T1036.003 | 968 | 2 | có (hạng 1: updater.exe) | malicious | có | có | có | 0/0 | 3 |
| s2_run_key_persistence | T1547.001 | 968 | 2 | có (hạng 2: reg.exe) | malicious | có | có | có | 0/0 | 3 |
| s3_scheduled_task | T1053.005 | 46 | 0 | KHÔNG | - | - | - | - | 0/0 | 0 |
| s4_service_creation | T1543.003 | 17 | 0 | KHÔNG | - | - | - | - | 0/0 | 0 |
| s5_certutil_download | T1105 | 284 | 0 | KHÔNG | - | - | - | - | 0/0 | 0 |
| s6_dropper_chain | T1036.003 | 671 | 1 | có (hạng 1: svchelper.exe) | malicious | có | không | không | 0/0 | 3 |
| s7_discovery_schtask | T1053.005 | 91 | 1 | có (hạng 1: winhelper.exe) | malicious | có | có | có | 0/0 | 2 |

## Luật Sigma (backtest)

| Kịch bản | Luật | Loại log | pySigma | TP/tiến trình tấn công | FP trên log kịch bản | FP trên log lành tính |
|---|---|---|---|---|---|---|
| s1_renamed_powershell | Renamed PowerShell Execution from Suspicious Location | process_creation | hợp lệ | 1/1 | 0 | 0/1796 |
| s1_renamed_powershell | PowerShell Web Request from Non-Standard Binary | process_creation | hợp lệ | 1/1 | 0 | 0/1796 |
| s1_renamed_powershell | Suspicious Registry Run Key Modification | registry_set | hợp lệ | 0/0 | 0 | 0/1171 |
| s2_run_key_persistence | Renamed PowerShell Execution from Temp Directory | process_creation | hợp lệ | 0/1 | 0 | 0/1796 |
| s2_run_key_persistence | Suspicious PowerShell-like Web Request from Unusual Path | process_creation | hợp lệ | 0/1 | 0 | 0/1796 |
| s2_run_key_persistence | Registry Persistence via Run Keys | registry_set | hợp lệ | 1/1 | 0 | 0/1171 |
| s6_dropper_chain | Suspicious Execution from Temp Directory | process_creation | hợp lệ | 1/3 | 1 | 2/1796 |
| s6_dropper_chain | Certutil Download from Remote Source | process_creation | hợp lệ | 1/3 | 0 | 0/1796 |
| s6_dropper_chain | Registry Run Key Persistence Modification | registry_set | hợp lệ | 1/1 | 0 | 0/1171 |
| s7_discovery_schtask | Execution of Executable from Temp Directory | process_creation | hợp lệ | 1/5 | 1 | 6/1796 |
| s7_discovery_schtask | Persistence via Scheduled Task Creation | process_creation | hợp lệ | 1/5 | 0 | 0/1796 |

## Luật phối hợp (backtest)

| Kịch bản | Luật | pySigma | TP/tiến trình tấn công | FP trên log kịch bản (tiến trình) | FP trên log lành tính (tiến trình) |
|---|---|---|---|---|---|
| s1_renamed_powershell | Suspicious Executable Running from Temp Folder and Initiatin | hợp lệ | 1/1 | 0 | 0/1798 |
| s1_renamed_powershell | Persistent Registry Run Key Modification via PowerShell | hợp lệ | 0/1 | 0 | 0/1840 |
| s2_run_key_persistence | Renamed PowerShell Executing Network Requests | hợp lệ | 0/1 | 0 | 0/1798 |
| s2_run_key_persistence | Suspicious Registry Modification via Shell | hợp lệ | 1/1 | 0 | 0/1840 |
| s6_dropper_chain | Suspicious Temp Executable Establishing Persistence | hợp lệ | 2/3 | 0 | 0/1840 |
| s7_discovery_schtask | Malicious Process Executing System Discovery and Persistence | hợp lệ | 3/5 | 0 | 0/1840 |

## Tổng hợp

- Seed recall: **4/7** (57%)
- Kết luận đúng (trên các kịch bản có seed và đã thẩm định): **4/4** (100%)
- ATT&CK khớp đúng: 3/4 | khớp ở mức kỹ thuật cha: 3/4
- Báo động giả (seed không thuộc tấn công bị kết luận độc hại/đáng ngờ): 0/0 (n/a)
- Luật: 11 sinh ra, 11 được pySigma xác nhận, 11 backtest được
- Luật nhắm vào tiến trình tấn công mà thực sự bắt được nó: 8/10
- Luật khớp nhầm trên chính log kịch bản: 2
- Khớp nhầm trên log lành tính tách riêng: 8 lần trên 17881 sự kiện đã đánh giá (0.45 trên 1000 sự kiện); 2 luật có ít nhất một lần khớp nhầm

## So sánh luật đơn với luật phối hợp

| | Luật đơn | Luật phối hợp |
|---|---|---|
| Sinh ra / backtest được | 11 / 11 | 6 / 6 |
| Nhắm vào tấn công và bắt được nó | 8/10 | 4/6 |
| Số luật khớp nhầm trên log kịch bản | 2/11 | 0/6 |
| Số luật khớp nhầm trên log lành tính | 2/11 | 0/6 |
| Tổng lần khớp nhầm trên log lành tính (đơn vị) | 8 (sự kiện) | 0 (tiến trình) |

Lưu ý: hai dòng cuối đơn vị khác nhau (sự kiện và tiến trình) nên chỉ so sánh trực tiếp tỷ lệ số luật có khớp nhầm.

## Giới hạn khi đọc số liệu

- Số kịch bản ít: tỷ lệ chỉ mang tính chỉ báo, không phải ước lượng thống kê.
- Seed providers được viết trước khi xem kết quả; kỹ thuật không có dấu hiệu nào trong số đó sẽ bị bỏ sót (seed recall thấp là kết quả thật).
- FP trên log lành tính chỉ đáng tin khi log đó đủ dài, đa dạng và tuyệt đối không chứa tấn công; cấu hình Sysmon ghi rất ít sự kiện mạng nên luật loại network_connection có ít dữ liệu để thử.
- Kết luận của mô hình ngôn ngữ có tính ngẫu nhiên: nên chạy lại vài lần và báo cáo khoảng dao động.

## Đồ thị so với log phẳng

Cùng seed, cùng mô hình, cùng prompt. Log phẳng: AI chỉ thấy sự kiện của chính tiến trình seed (không tổ tiên, không hậu duệ, không FACTS liên tiến trình). Danh sách seed vẫn do đồ thị chọn.

| Kịch bản | Kết luận (đồ thị) | Kết luận (phẳng) | ATT&CK đúng (đồ thị) | ATT&CK đúng (phẳng) | Luật (đồ thị / phẳng) |
|---|---|---|---|---|---|
| s1_renamed_powershell | malicious | malicious | có | không | 3 / 3 |
| s2_run_key_persistence | malicious | suspicious | có | có | 3 / 3 |
| s6_dropper_chain | malicious | malicious | không | không | 3 / 2 |
| s7_discovery_schtask | malicious | malicious | có | có | 2 / 2 |

| Thước đo | Đồ thị | Log phẳng |
|---|---|---|
| Kết luận đúng (seed tấn công) | 4/4 | 4/4 |
| ATT&CK khớp đúng | 3/4 | 2/4 |
| ATT&CK khớp ở mức kỹ thuật cha | 3/4 | 2/4 |
| Báo động giả (seed lành tính bị kết luận độc hại/đáng ngờ) | 0/0 | 0/0 |
| Luật sinh ra / backtest được | 11 / 11 | 10 / 10 |
| Luật nhắm vào tấn công và bắt được nó | 8/10 | 6/9 |
| Luật khớp nhầm trên log kịch bản | 2/11 | 3/10 |
| Luật khớp nhầm trên log lành tính | 2/11 | 3/10 |

Lưu ý: chỉ mang tính chỉ báo khi số kịch bản ít; kết luận của AI dao động giữa các lần chạy nên cần lặp lại; bản log phẳng vẫn được xem trường Parent* nằm trong chính sự kiện tạo tiến trình (bảo đảm công bằng cho log phẳng).
