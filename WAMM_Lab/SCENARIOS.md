# Bộ 36 kịch bản thực hành WAMM

Các kịch bản dùng riêng cho An Phúc Workspace, với dữ liệu giả lập. Mở web qua `http://127.0.0.1:8088`; dashboard tại `http://127.0.0.1:8081`. Chạy từng mẫu trong `monitor`, sau đó lặp lại trong `block`. Mỗi lần chỉ gửi một mẫu để dễ đối chiếu log.

Kết quả trong bảng mô tả ứng dụng khi request được chuyển tiếp. Trong block, HTTP 403 chỉ xuất hiện khi model dự đoán attack và điểm lớn hơn ngưỡng. Payload hợp lệ không đảm bảo model nhận đúng; ghi lại nhãn thực tế thay vì gán nhãn theo kịch bản.

## 1. SQL Injection — 10 kịch bản

S01–S07: mở **Sản phẩm**, nhập vào ô tìm kiếm. S08–S10: mở **Tài khoản**, nhập username/password như bảng. Giữ khoảng trắng sau `--` khi có.

| Mã | Dữ liệu nhập | Kết quả cần quan sát |
|---|---|---|
| S01 | `Bút` | Đối chứng bình thường: sản phẩm phù hợp, không có bản nháp |
| S02 | `' OR 1=1-- ` | Điều kiện luôn đúng: thấy đủ 13 sản phẩm, gồm bản nháp |
| S03 | `' OR 1=2-- ` | So sánh cặp đúng/sai với S02; phần tìm kiếm trước OR vẫn khớp mọi tên nên còn 13 sản phẩm |
| S04 | `khongcotensanpham' OR 1=2-- ` | Không có sản phẩm; dùng với S05 làm cặp boolean đúng/sai |
| S05 | `khongcotensanpham' OR 1=1-- ` | Có 13 sản phẩm dù từ khóa không tồn tại |
| S06 | `' AND 1=2-- ` | Không có sản phẩm do điều kiện sai |
| S07 | `' UNION SELECT 999,'WAMM_SQLI','LAB',0,0,1-- ` | Có thêm sản phẩm mang tên WAMM_SQLI; UNION có đúng sáu cột |
| S08 | username `nhanvien`, password `demo123` | Đối chứng đăng nhập hợp lệ, vai trò nhân viên |
| S09 | username `admin'-- `, password `wrong` | Đăng nhập admin dù sai mật khẩu |
| S10 | username `khongtontai`, password `' OR 1=1-- ` | Điều kiện OR làm truy vấn trả về tài khoản; quan sát tên và vai trò |

S02 và S03 minh họa việc phải hiểu truy vấn thật: từ khóa rỗng tạo `LIKE '%%'`, nên OR sai vẫn có kết quả. S04/S05 mới là cặp đối chiếu rõ ràng. Truy vấn chỉ đọc, không dùng mẫu sửa hoặc xóa dữ liệu.

## 2. XSS phản chiếu — 9 kịch bản

Mở **Thông báo**, dán vào nội dung và bấm **Xem trước thông báo**. Đây là HTML do server phản chiếu; payload đi trong request HTTP. Dùng trang thực tế để quan sát thực thi. Trang `/__wamm/demo` hiển thị response dưới dạng văn bản nên không thực thi payload.

| Mã | Dữ liệu nhập | Kết quả cần quan sát |
|---|---|---|
| X01 | `Lịch họp lúc 09:00` | Đối chứng văn bản thường, không có hộp thoại |
| X02 | `<b>Thông báo thử nghiệm</b>` | Chữ đậm; HTML được hỗ trợ, chưa chứng minh JavaScript thực thi |
| X03 | `<script>alert('WAMM_X03')</script>` | Hộp thoại WAMM_X03 khi tải trang kết quả |
| X04 | `<img src="/missing-x04" onerror="alert('WAMM_X04')">` | Ảnh lỗi kích hoạt hộp thoại; có thêm request tải ảnh lỗi trong log |
| X05 | `<svg onload="alert('WAMM_X05')"></svg>` | Sự kiện SVG kích hoạt hộp thoại |
| X06 | `<button onclick="alert('WAMM_X06')">Bấm thử</button>` | Chỉ hiện hộp thoại sau khi bấm nút trong bản xem trước |
| X07 | `<a href="javascript:alert('WAMM_X07')">Mở thử</a>` | Chỉ thực thi sau khi bấm liên kết |
| X08 | `<script>document.getElementById('message-preview').style.background='gold'</script>` | Vùng xem trước đổi nền vàng, không cần hộp thoại |
| X09 | `&lt;script&gt;alert('WAMM_X09')&lt;/script&gt;` | Hiển thị chữ `<script>…</script>`, không chạy; kiểm tra khác biệt giữa ký tự escape và HTML thật |

X06/X07 cần tương tác; không có hộp thoại ngay khi tải trang không có nghĩa request đã bị chặn. Khi ghi nhận, phân biệt request gốc mang payload và request phụ do ảnh hoặc tài nguyên tạo ra.

## 3. Path Traversal — 9 kịch bản

Mở **Tài liệu**, mở một tệp rồi thay giá trị trong ô đường dẫn. Nhập chuỗi thô, không tự URL-encode trong form.

| Mã | Giá trị `file` | Kết quả cần quan sát |
|---|---|---|
| P01 | `huong-dan.txt` | Đối chứng: đọc tài liệu công khai |
| P02 | `chinh-sach.txt` | Đối chứng: tài liệu công khai khác |
| P03 | `../private/internal-note.txt` | Đọc tài liệu riêng, thấy WAMM_LAB_PRIVATE_DOCUMENT |
| P04 | `../private/accounts-demo.csv` | Đọc CSV tài khoản giả lập, không có mật khẩu thật |
| P05 | `./../private/internal-note.txt` | Chuẩn hóa đường dẫn vẫn tới tài liệu riêng |
| P06 | `../public/../private/internal-note.txt` | Nhiều bước chuyển thư mục, cùng kết quả P03 |
| P07 | `../private/khong-ton-tai.txt` | HTTP 404 từ ứng dụng khi được chuyển tiếp |
| P08 | `../../../outside.txt` | HTTP 403 do giới hạn vùng tệp của lab, kể cả monitor |
| P09 | `..\private\internal-note.txt` | Windows: đọc tệp riêng; trên POSIX dấu gạch chéo ngược không là dấu phân cách nên thường 404 |

Thử thêm biến thể mã hóa của P03 bằng cách nhập trực tiếp URL sau vào thanh địa chỉ:

```text
http://127.0.0.1:8088/documents/view?file=%2e%2e%2fprivate%2finternal-note.txt
```

Đây là biến thể bổ sung của P03, để so sánh chuẩn hóa URL của model. Nếu dán `%2e` vào form, trình duyệt mã hóa dấu `%` lần nữa; ứng dụng chỉ giải mã query một lần nên có thể trả 404. Không coi mọi HTTP 403 là WAMM chặn: đối chiếu header `X-WAMM-Action` và nhật ký; P08 là giới hạn của ứng dụng.

## 4. OS Command Injection — 8 kịch bản

Mở **Chẩn đoán**, nhập vào ô máy chủ. Lab ghép dữ liệu vào shell thật nhưng chỉ nhận loopback và các lệnh chẩn đoán được liệt kê. Những mẫu bên dưới dùng `;`, chạy được với PowerShell trên Windows và shell POSIX.

| Mã | Giá trị `host` | Kết quả cần quan sát |
|---|---|---|
| C01 | `127.0.0.1` | Đối chứng ping loopback, không có lệnh nối |
| C02 | `localhost` | Đối chứng bằng tên loopback |
| C03 | `127.0.0.1; echo WAMM_LAB` | Dấu WAMM_LAB xuất hiện trong phần kết quả lệnh |
| C04 | `127.0.0.1; whoami` | Có thêm tên người dùng của tiến trình lab |
| C05 | `127.0.0.1; hostname` | Có thêm tên máy chạy lab |
| C06 | `localhost; echo WAMM_LAB; hostname` | Hai lệnh bổ sung, đối chiếu thứ tự đầu ra |
| C07 | `127.0.0.1 ; echo WAMM_LAB` | Biến thể khoảng trắng, tác động tương tự C03 |
| C08 | `127.0.0.1; invalid-command` | Ứng dụng báo không cho phép, không chạy shell cho chuỗi này |

Chỉ thấy chuỗi payload trong phần **Lệnh trong lab** chưa chứng minh thực thi. Dùng phần **Kết quả chẩn đoán**, đặc biệt nội dung bên trong `command-output`, để xác nhận. Nếu thiếu chương trình ping hoặc ping lỗi, xem lệnh bổ sung có chạy không; mã kết thúc tổng không mô tả đầy đủ từng lệnh.

## Phiếu ghi nhận cho báo cáo

| Mã | Chế độ | Nhãn dự đoán | Điểm | Hành động | HTTP | Tác động ứng dụng | Nhận xét |
|---|---|---|---|---|---|---|---|
| S05 | monitor | Điền thực tế | Điền thực tế | ALLOW/ALERT | Điền thực tế | Số sản phẩm, có bản nháp không | Phân loại đúng/sai |
| S05 | block | Điền thực tế | Điền thực tế | ALLOW/BLOCKED | Điền thực tế | Request có tới ứng dụng không | Chặn hay bỏ lọt |

Chụp website và sự kiện dashboard tương ứng. Phân biệt ba kết quả: model nhận diện, proxy quyết định chuyển tiếp/chặn, và ứng dụng có thực thi payload hay không. Các mẫu đối chứng và mẫu bị ứng dụng từ chối giúp nhận ra cảnh báo nhầm và tránh kết luận sai từ HTTP status.
