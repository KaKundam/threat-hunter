# Kết quả đánh giá

- Thời điểm: 2026-12-17 22:44:59 | mô hình: `None`
- Ngưỡng seed: 4 điểm | log lành tính tách riêng: 0 file

## Theo kịch bản

| Kịch bản | Kỹ thuật | Sự kiện | Seed | Tìm thấy seed tấn công | Kết luận | Đúng kết luận | ATT&CK đúng | ATT&CK (mức cha) | Báo động giả | Số luật |
|---|---|---|---|---|---|---|---|---|---|---|
| s1_renamed_powershell | T1036.003 | 968 | 2 | có (hạng 1: updater.exe) | - | - | - | - | 0/0 | 0 |
| s2_run_key_persistence | T1547.001 | 968 | 2 | có (hạng 2: reg.exe) | - | - | - | - | 0/0 | 0 |
| s3_scheduled_task | T1053.005 | 46 | 0 | KHÔNG | - | - | - | - | 0/0 | 0 |
| s4_service_creation | T1543.003 | 17 | 0 | KHÔNG | - | - | - | - | 0/0 | 0 |
| s5_certutil_download | T1105 | 284 | 0 | KHÔNG | - | - | - | - | 0/0 | 0 |
| s6_dropper_chain | T1036.003 | 671 | 1 | có (hạng 1: svchelper.exe) | - | - | - | - | 0/0 | 0 |
| s7_discovery_schtask | T1053.005 | 91 | 1 | có (hạng 1: winhelper.exe) | - | - | - | - | 0/0 | 0 |

## Luật Sigma (backtest)

| Kịch bản | Luật | Loại log | pySigma | TP/tiến trình tấn công | FP trên log kịch bản | FP trên log lành tính |
|---|---|---|---|---|---|---|

## Luật phối hợp (backtest)

| Kịch bản | Luật | pySigma | TP/tiến trình tấn công | FP trên log kịch bản (tiến trình) | FP trên log lành tính (tiến trình) |
|---|---|---|---|---|---|

## Tổng hợp

- Seed recall: **4/7** (57%)
- Kết luận đúng (trên các kịch bản có seed và đã thẩm định): **0/0** (n/a)
- ATT&CK khớp đúng: 0/0 | khớp ở mức kỹ thuật cha: 0/0
- Báo động giả (seed không thuộc tấn công bị kết luận độc hại/đáng ngờ): 0/0 (n/a)
- Luật: 0 sinh ra, 0 được pySigma xác nhận, 0 backtest được
- Luật nhắm vào tiến trình tấn công mà thực sự bắt được nó: 0/0
- Luật khớp nhầm trên chính log kịch bản: 0
- Khớp nhầm trên log lành tính tách riêng: 0 lần trên 0 sự kiện đã đánh giá (n/a trên 1000 sự kiện); 0 luật có ít nhất một lần khớp nhầm

## So sánh luật đơn với luật phối hợp

| | Luật đơn | Luật phối hợp |
|---|---|---|
| Sinh ra / backtest được | 0 / 0 | 0 / 0 |
| Nhắm vào tấn công và bắt được nó | 0/0 | 0/0 |
| Số luật khớp nhầm trên log kịch bản | 0/0 | 0/0 |
| Số luật khớp nhầm trên log lành tính | 0/0 | 0/0 |
| Tổng lần khớp nhầm trên log lành tính (đơn vị) | 0 (sự kiện) | 0 (tiến trình) |

Lưu ý: hai dòng cuối đơn vị khác nhau (sự kiện và tiến trình) nên chỉ so sánh trực tiếp tỷ lệ số luật có khớp nhầm.

## Giới hạn khi đọc số liệu

- Số kịch bản ít: tỷ lệ chỉ mang tính chỉ báo, không phải ước lượng thống kê.
- Seed providers được viết trước khi xem kết quả; kỹ thuật không có dấu hiệu nào trong số đó sẽ bị bỏ sót (seed recall thấp là kết quả thật).
- FP trên log lành tính chỉ đáng tin khi log đó đủ dài, đa dạng và tuyệt đối không chứa tấn công; cấu hình Sysmon ghi rất ít sự kiện mạng nên luật loại network_connection có ít dữ liệu để thử.
- Kết luận của mô hình ngôn ngữ có tính ngẫu nhiên: nên chạy lại vài lần và báo cáo khoảng dao động.
