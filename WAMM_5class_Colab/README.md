# Phân loại request HTTP thành 5 lớp

## Chạy trên Google Colab

1. Tải nguyên thư mục `WAMM_5class_Colab` lên `MyDrive/Pentest/`. Giữ nguyên tên các file và thư mục con. Gói đã có dữ liệu xử lý sẵn, không cần tải DB gốc hay checkpoint lên Drive.
2. Mở [Train_5class.ipynb](Train_5class.ipynb) bằng Google Colab. Chọn GPU nếu có. Chạy các ô 1–3 để cài thư viện, kết nối Drive, sao chép dữ liệu vào máy ảo và kiểm tra cache. Nếu đặt thư mục ở nơi khác, sửa `SRC` ở mục 2.
3. Mặc định `MODELS='xgb'` chạy XGBoost. Đặt `'rf'` để chạy Random Forest hoặc `'both'` để so sánh hai mô hình. Đổi `RUN_LABEL` mỗi khi chạy thí nghiệm mới. RF dùng CPU. XGBoost tự chọn GPU nếu có, nếu không sẽ dùng CPU.
4. Chạy mục 4 khi muốn huấn luyện. Mục 5 hiển thị precision, recall và tỷ lệ báo nhầm Normal. Model, bộ tiền xử lý, bảng điểm và log được lưu cạnh thư mục này trong `MyDrive/Pentest/`. Đường dẫn chính xác nằm ở biến `OUT`.
5. Mục 6 mặc định tắt. Sau khi chốt model trên validation, đặt `RUN_TEST=True` để đánh giá test một lần. Một phần dữ liệu ngoài từng được đánh giá trong thí nghiệm trước.

Nếu mất kết nối, chỉ dùng `RESUME=True` với cùng cấu hình và môi trường. Trial đã hoàn tất có thể được dùng lại. Trial bị ngắt giữa chừng sẽ chạy từ đầu.

## Dữ liệu đã chuẩn bị

| ID | Lớp | Train | Validation | Test |
|---:|---|---:|---:|---:|
| 0 | Normal | 80.668 | 28.764 | 28.715 |
| 1 | OS Command Injection | 17.351 | 5.805 | 5.780 |
| 2 | Path Traversal | 14.113 | 4.718 | 4.741 |
| 3 | SQL Injection | 82.961 | 28.782 | 28.850 |
| 4 | XSS | 8.797 | 2.821 | 2.846 |
| | **Tổng** | **203.890** | **70.890** | **70.932** |

345.712 mẫu từ WAMM, HttpParams, SecLists và MGM giữ nguyên phân vùng theo nguồn. Mô hình chỉ có năm đầu ra trên. Mỗi dòng nhãn one-hot có một số 1 ở cột tương ứng với ID lớp. Ví dụ SQL Injection có nhãn `[0,0,0,1,0]`.

Trong `dataset_five_class_onehot_20261212`, mỗi tập gồm 266 cột số trong `X_*.npy`, 15 cột one-hot của method, nhóm Content-Type và phiên bản HTTP trong `categorical_*.npz`, cùng 12.000 cột TF-IDF trong `text_*.npz`. Trainer ghép thành 12.281 cột. Encoder học trên toàn bộ train. Giá trị mới được mã hóa thành toàn số 0 trong nhóm tương ứng. TF-IDF và chi-square học trên 4.000 mẫu train mỗi lớp.

RF và XGBoost dùng nhãn nguyên `y_*.npy`. Các file `y_*_onehot.npy` lưu nhãn năm cột riêng, không ghép vào đầu vào. Giữ nguyên các file JSON, ID và hai bộ tiền xử lý joblib để kiểm tra dữ liệu và dự đoán. [Kết quả kiểm tra gói](dataset_five_class_onehot_20261212/verification_portable.json) ghi số dòng, số cột và các kiểm tra đã qua.

Sau khi train, dùng `predict.py --run-dir` trỏ tới thư mục kết quả và `--request-file example_normal_request.txt` để thử dự đoán offline. Tệp `requirements.txt` ghi các thư viện cần thiết. Notebook đã được kiểm tra cú pháp tại máy local, chưa chạy trên Colab.
