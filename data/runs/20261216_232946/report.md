# Báo cáo Threat Hunting tự động

- Log: `data\raw\sysmon_test.jsonl`
- Thời điểm chạy: 2026-12-16 23:34:44
- Mô hình: `gemini-3.5-flash-lite`
- Số seed đáng ngờ được thẩm định: 2
- Token đã dùng: 1884 vào / 227 ra

## Tổng hợp

| # | Seed | Điểm | Kết luận | ATT&CK | Luật đơn | Luật phối hợp |
|---|---|---|---|---|---|---|
| 2 | reg.exe | 4 | BENIGN (high) | - | 0 | 0 |
| 1 | updater.exe | 10 | LỖI | - | 0 | 0 |

## #2 reg.exe

Điểm seed: **4**. Dấu hiệu khiến tiến trình được chọn:

- [persistence_by_lolbin] ghi khóa duy trì quyền truy cập ...-2346498780-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabTest

**Kết luận: BENIGN** (độ tin cậy: high)

Tien trinh powershell da goi cong cu reg.exe de them mot khoa Run registry thiet lap notepad.exe tu dong chay khi dang nhap. Day la hanh vi thiet lap persistence co ban, tuy nhien trong bo du lieu nay, day chi la mot bai tap hoac kiem tra tinh nang thuc te khong chua ma doc hai.

Chuỗi hành vi:

1. P5 khoi chay powershell tu explorer.exe.
2. P6 (reg.exe) duoc goi boi powershell de sua doi registry.

Giải thích lành tính có thể có:

- Nguoi dung hoac quan tri vien dang thuc hien kiem tra tinh nang tu khoi dong (persistence test) bang cach them mot ung dung vo hai nhu notepad.exe vao khoi dong.

Không sinh luật vì kết luận không phải malicious/suspicious.

## #1 updater.exe

Điểm seed: **10**. Dấu hiệu khiến tiến trình được chọn:

- [risky_location] chạy từ thư mục Temp
- [renamed_copy] cùng sha256 với powershell.exe hợp lệ nhưng mang tên khác
- [network_from_risky_location] có 1 kết nối mạng

**Lỗi khi xử lý seed này:** `ServerError: 503 UNAVAILABLE. {'error': {'code': 503, 'message': 'This model is currently experiencing high demand. Spikes in demand are usually temporary. Please try again later.', 'status': 'UNAVAILABLE'}}`

## Giới hạn cần nhớ

- Seed chỉ được chọn bởi các dấu hiệu đã lập trình sẵn; tấn công không có dấu hiệu đó sẽ không được phát hiện.
- Kết luận do mô hình ngôn ngữ đưa ra và có thể sai; IoC đã được đối chiếu với dữ liệu nhưng cần người kiểm tra.
- Luật Sigma (đơn và phối hợp) chỉ được kiểm tra cú pháp; hãy backtest trên log lành tính trước khi triển khai.
- Luật phối hợp chỉ có ý nghĩa khi hệ thống phát hiện đích hỗ trợ correlation của Sigma; mô hình chuỗi ở đây chỉ gồm các sự kiện của MỘT tiến trình neo hoặc tiến trình con trực tiếp của nó.
