# An Phúc Workspace — WAMM Web Lab

Bộ thực hành chi tiết: [36 kịch bản cho bốn loại tấn công](SCENARIOS.md), gồm payload, nơi nhập, kết quả dự kiến và phiếu ghi nhận monitor/block.

Web thực hành riêng, không cần Juice Shop hoặc Docker. Dùng thư viện chuẩn Python; proxy cần môi trường và checkpoint WAMM hiện có.

Từ thư mục gốc dự án:

```powershell
.\.venv\Scripts\python.exe WAMM_Lab/run.py --mode monitor
```

Mở website qua http://127.0.0.1:8088 và dashboard tại http://127.0.0.1:8081. Có thể nhấp đúp `start_monitor.cmd`. Dừng bằng Ctrl+C rồi chạy với `--mode block` hoặc `start_block.cmd` để thử chặn. `--threshold` mặc định 0.8; chỉ chặn khi model dự đoán attack với điểm lớn hơn ngưỡng. Model có thể phân loại nhầm; đối chiếu log với kết quả ứng dụng.

Website có tổng quan, 12 sản phẩm công khai và một sản phẩm ẩn, ba tài khoản, bốn đơn hàng, trình soạn thông báo HTML, ba tài liệu công khai, hai tài liệu riêng và công cụ chẩn đoán. Dữ liệu hoàn toàn giả lập, lưu ở `WAMM_Lab/data`; log riêng theo chế độ tại `WAMM_Lab/logs`.

| Loại | Chức năng và tham số | Mẫu thực hành | Kết quả khi được chuyển tiếp |
|---|---|---|---|
| SQL Injection | `/products?search=...` | `' OR 1=1-- ` | Hiển thị cả sản phẩm bản nháp, từ 12 thành 13 sản phẩm |
| SQL Injection | POST `/login`, `username`, `password` | Username `' OR 1=1-- `, password bất kỳ | Đăng nhập tài khoản đầu tiên dù không biết mật khẩu |
| XSS phản chiếu | `/support?message=...` | `<script>alert('WAMM_XSS')</script>` | Trình duyệt thực thi script và hiện hộp thoại |
| Path Traversal | `/documents/view?file=...` | `../private/internal-note.txt` | Đọc tài liệu ngoài thư mục công khai, có dấu `WAMM_LAB_PRIVATE_DOCUMENT` |
| OS Command Injection | `/tools?host=...` | `127.0.0.1; echo WAMM_LAB` | Chạy thêm lệnh và hiện dấu `WAMM_LAB` trong kết quả |

Nhập payload trực tiếp trong form để trình duyệt mã hóa query. Thử thao tác bình thường trước, sau đó cùng payload ở monitor và block; ghi lại nhãn, điểm, hành động, HTTP status và tác động ứng dụng. Trang `/guide` có hướng dẫn ngay trong website. `/__wamm/demo` trên proxy gửi mẫu tới đúng endpoint và hiển thị response dưới dạng văn bản; XSS chỉ thực thi khi mở trang thông báo thực tế.

Tài khoản thường: `nhanvien / demo123`; quản trị: `admin / admin-demo`. SQL chạy trên kết nối chỉ đọc. Traversal chỉ đọc trong vùng tệp lab. Chẩn đoán dùng shell thật nhưng giới hạn loopback và các lệnh `whoami`, `hostname`, `echo WAMM_LAB`, thời gian tối đa 6 giây. Server chỉ bind localhost.

Chạy riêng website, không cần model:

```powershell
.\.venv\Scripts\python.exe WAMM_Lab/server.py
```

Cổng 8080 truy cập trực tiếp sẽ bỏ qua WAMM, dùng làm đối chứng. Dùng cổng 8088 khi cần phân loại và ghi log. Có thể đổi các cổng bằng `--app-port`, `--proxy-port`, `--dashboard-port`; chọn checkpoint bằng `--run-dir`.
