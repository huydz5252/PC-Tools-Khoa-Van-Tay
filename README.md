# Công cụ PC cho hệ thống khóa cửa vân tay

Thư mục này chứa phần công việc PC. Các lệnh chạy trong PowerShell tại thư mục `PC-Tools`.

| Tệp | Công việc |
| --- | --- |
| `firmware_pack.py` | Nén heatshrink, ký ECDSA P-256, xác minh chữ ký và phục hồi BIN. |
| `test_log_duplicates.py` | Mô phỏng ngoại tuyến cách ESP32 xử lý log trùng theo cặp device/event. |
| `Wireshark-Hotspot.txt` và `Bang-do.csv` | Bắt gói HTTP/HTTPS qua Windows Mobile Hotspot và ghi số liệu. |

1. Chạy `python test_log_duplicates.py` để kiểm tra năm ca giao log. Thành công khi dòng cuối hiện `PASS`.
2. Xem [hướng dẫn cài đặt và đóng gói](Huong-dan.txt). Thực hiện với BIN build cho STM32 của nhóm. Công cụ xác minh chữ ký trên PC và tạo BIN để đưa lên trang OTA của ESP32.
3. Xem [hướng dẫn đo qua hotspot](Wireshark-Hotspot.txt). Đo `/status` trước, sau đó thử OTA và lưu lượng đám mây trên mô hình.

ESP32 trong repository trao đổi với Google Apps Script qua HTTPS. Mô phỏng log trùng dùng dữ liệu tổng hợp và chạy ngoại tuyến. Việc thử OTA trên bo và điền số liệu Wireshark cần mô hình thực tế.
