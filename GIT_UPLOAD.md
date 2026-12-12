# Mã nguồn và các tệp dữ liệu

Repository theo dõi mã Python, notebook, tài liệu, biểu đồ và các bảng kết quả tổng hợp. File ma trận dữ liệu, checkpoint, preprocessor và ZIP được giữ tại máy local hoặc Google Drive, theo quy tắc trong `.gitignore`.

## Chạy trên Colab

Upload dữ liệu `WAMM_5class_Colab.zip` và bộ kiểm tra `WAMM_production_100.npz` lên Drive theo hướng dẫn notebook. Các file này không có trong bản clone Git. Giữ nguyên phiên bản dữ liệu và hai preprocessor đi kèm vì trainer kiểm tra checksum trước khi chạy.

## Chạy server

Tải checkpoint và bộ tiền xử lý từ Drive về thư mục `WAMM_Server/model_output` theo hướng dẫn trong `WAMM_Server/README.md`. Model cũng không được đưa vào Git. Không tự tạo lại preprocessor khi đang sử dụng checkpoint đã huấn luyện.

## Đẩy mã nguồn

Từ thư mục dự án, chạy `git status` để xem các thay đổi, sau đó dùng `git add`, `git commit` và `git push origin main` như bình thường. Tránh dùng `git add -f` với dữ liệu hoặc checkpoint vì thao tác này bỏ qua `.gitignore`.

Các file đã được commit trước khi có `.gitignore` phải được bỏ khỏi index và khỏi commit chưa push. Chỉ xóa file trong working directory hoặc chỉ thêm `.gitignore` sẽ không loại file lớn khỏi lịch sử cần gửi lên remote.
