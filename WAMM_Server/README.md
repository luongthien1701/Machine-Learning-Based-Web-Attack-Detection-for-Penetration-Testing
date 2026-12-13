# Server WAMM năm lớp

## Demo bằng trình duyệt

Web mục tiêu là **An Phúc Workspace**, lab riêng thay Juice Shop. Chạy toàn bộ ứng dụng, proxy và dashboard từ thư mục gốc:

```powershell
.\.venv\Scripts\python.exe WAMM_Lab/run.py --mode monitor
```

Mở http://127.0.0.1:8088 để thao tác website, http://127.0.0.1:8081 để xem dashboard. Dừng bằng Ctrl+C rồi chạy với `--mode block` để so sánh. Xem [hướng dẫn lab và bốn loại tấn công](../WAMM_Lab/README.md).

Trang http://127.0.0.1:8088/__wamm/demo gửi HTTP thật tới đúng chức năng của lab, hiển thị nhãn, điểm, hành động, ngưỡng, HTTP status và phản hồi dạng văn bản. Các giá trị dự đoán đọc từ header proxy. Mở website để quan sát tác động XSS trong trình duyệt.

Nếu dùng cổng khác, đổi 8088 trong URL thành cổng proxy đã cấu hình. Cần khởi động lại server sau khi cập nhật mã để sử dụng trang demo và các header kết quả mới.

Server độc lập dùng hybrid với 266 đặc trưng số, one-hot method/media/protocol và TF-IDF. Lớp đầu ra gồm Normal, OS Command Injection, Path Traversal, SQL Injection và XSS. Bộ tiền xử lý được nạp một lần cùng model.

## Đưa model Colab về máy

Tải thư mục kết quả của model đã chọn trên Drive về thư mục `WAMM_Server/model_output`. Khi notebook train riêng RF và XGBoost, mỗi thư mục `rf` hoặc `xgb` có bộ metadata riêng. Giữ metadata cùng đúng model của lượt đó.

Các file cần có gồm `model_schema.json`, `selection.json`, `text_preprocessor.joblib`, `categorical_preprocessor.joblib` và checkpoint `xgb.ubj` hoặc `rf.joblib`. Có thể tải nguyên thư mục kết quả. Không cần chép dataset. Server kiểm tra phiên bản, checksum bộ tiền xử lý, thứ tự lớp và số cột trước khi chạy.

Thư mục mới chưa chứa checkpoint Colab. Server chỉ nhận model hybrid năm lớp tương thích. Dùng `--run-dir` nếu lưu checkpoint ở nơi khác.

## Chạy server

Từ `D:\Learn\Pentest`, dùng môi trường `.venv` hiện có. Nếu tạo môi trường mới, cài `WAMM_Server/requirements.txt` trước. Phiên bản scikit-learn cần khớp metadata của model, hiện là 1.6.1.

Chạy riêng lab bằng `.\.venv\Scripts\python.exe WAMM_Lab/server.py` ở cổng 8080, sau đó chạy

```powershell
.\.venv\Scripts\python.exe WAMM_Server/waf_monitor.py --run-dir WAMM_Server/model_output --target http://127.0.0.1:8080 --proxy-port 8088 --dashboard-port 8081 --mode monitor
```

Truy cập ứng dụng qua http://127.0.0.1:8088 và dashboard ở http://127.0.0.1:8081. Mặc định server chỉ lắng nghe localhost, dùng CPU cho suy luận. Muốn chọn checkpoint cụ thể, thêm `--model rf` hoặc `--model xgb` với thư mục chứa model đó.

`monitor` chỉ cảnh báo khi dự đoán là attack và điểm lớn hơn ngưỡng (mặc định 0,80). `block` trả HTTP 403 trong cùng điều kiện. Điểm bằng hoặc dưới ngưỡng được ghi ALLOW và chuyển tiếp, không có trạng thái REVIEW. Nhãn và điểm dự đoán gốc vẫn được giữ trong log để tra cứu. Lỗi suy luận được ghi Unknown với hành động ALLOW. Bộ đếm và bộ lọc cảnh báo chỉ tính ALERT/BLOCKED. Những sự kiện REVIEW lịch sử được giữ trong file log nhưng không hiển thị trên dashboard mới. HTTP framing không hỗ trợ hoặc body quá 2 MiB vẫn bị từ chối trước khi chuyển tiếp.

Mặc định bỏ qua tài nguyên tĩnh GET không có query. Thêm `--log-all-static` để phân tích cả chúng. Log request và xác suất lưu trong `WAMM_Server/logs/alerts.db` và `alerts.jsonl`. Dashboard giữ nhãn dự đoán cùng hành động ALLOW, ALERT, REVIEW hoặc BLOCKED.

## Kiểm tra đã chạy

```powershell
.\.venv\Scripts\python.exe -B WAMM_Server/test_server.py
```

Kiểm tra dùng cache năm lớp trong `WAMM_5class_Colab` để tạo hai model nhỏ tạm thời. Đã xác nhận đầu vào 12.281 cột, kết quả RF/XGB khớp suy luận trực tiếp, proxy chuyển tiếp/chặn/ALLOW và dashboard API hoạt động qua HTTP local. Các model kiểm tra tự xóa khi kết thúc. Chưa kiểm tra với checkpoint Colab của bạn và ứng dụng mục tiêu thực tế.
