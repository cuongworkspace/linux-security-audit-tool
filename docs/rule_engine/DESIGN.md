# Rule Engine Design V1

Bản 13/12/2026 cho Project Audit Linux Tool. Phạm vi từ Final Snapshot tới kết quả theo module. Ưu tiên Master Design & Implementation Prompt ngày 13/12 và kế hoạch 7 giai đoạn đã duyệt. Các bảng ba trạng thái trong tài liệu cũ và chú thích đầu YAML chỉ có giá trị lịch sử. Các toán tử, ràng buộc, ID và tham chiếu của Registry vẫn giữ nguyên.

## 1. Điểm tích hợp

1. main.py nhận danh sách module hoặc lấy các cờ Boolean trong up_module. Chỉ chọn một lần và giữ thứ tự trong audit_linux.snapshot.MODULES. Cùng danh sách được truyền cho Loader và snapshot(selection=...). Module tắt không được mở tệp rule, chạy Pipeline hay tạo kết quả.
2. Chế độ --assess nạp YAML an toàn từ thư mục registry đi kèm mã nguồn. Mỗi tệp mang tên module đã đối chiếu. Source Registry dùng chung. Không suy tên từ ID, không nạp biểu thức, không kiểm Schema lúc đánh giá. Kiểm định YAML, liên kết, phạm vi và tính toàn vẹn thuộc bộ test phát triển.
3. Hàm snapshot đã hỗ trợ lựa chọn. Dùng lại run_module của hệ thống, không đụng tới quy trình thu thập, trích xuất, quyết định thủ công và cleanup. Gọi kiểm tra tính nhất quán tại ranh giới tích hợp trước khi vào Engine.
4. Engine nhận từ điển trực tiếp. Duyệt từng module trong tập rule được nạp, lấy bản sao bằng rule_input. Mỗi rule dùng một valid_evidence riêng. Xử lý hết các yêu cầu dữ liệu, sau đó tính giá trị Boolean của nhóm gốc và tạo đúng một object. Không đọc Snapshot từ đĩa, không gọi lại Collector.
5. main tạo chuỗi JSON hoàn chỉnh với allow_nan=False trước khi ghi stdout. Cách gọi có đối số module và không có --assess tiếp tục xuất Snapshot. Mã thoát 0, 2, 1 lần lượt ứng với các Pipeline đều success, có partial, có error. Mã 3 dành riêng cho sự cố thực thi ngoài hợp đồng. FAIL của rule không thay đổi mã thoát.

## 2. Hợp đồng dữ liệu

Snapshot có dạng module → status, data, error. data chứa các khóa phẳng chính thức. Chẳng hạn users.users[*].uid là một khóa nguyên vẹn. Dấu [*] chỉ hướng dẫn kiểm tra danh sách các giá trị đã chiếu. Module Users & Groups được đăng ký là users, gồm cả GRP-001 và các ID USR. Nguồn của FW-002 là SRC-FW-003. Mỗi liên kết có thể tra ở [bảng đối chiếu](traceability.csv).

| Đầu vào | Đọc lỗi của Engine | Kiểm tra và kết quả |
|---|---|---|
| Module tắt | Không | Không có phần tử |
| success | Không | Kiểm tra đủ các rule |
| partial | Một lần cho cả module | Kiểm tra đủ các rule trên dữ liệu sẵn có |
| error | Một lần cho cả module | Tạo FAIL cho từng rule, giữ reference, không tạo lỗi evidence |
| Không chọn module | Không | results rỗng và ba danh sách lỗi rỗng |

Engine không chuyển trạng thái Pipeline theo số lượng lỗi hay null. Tại main, phép kiểm độc lập chỉ dùng số lượng hai danh sách để nhận biết success có lỗi hoặc partial/error thiếu chẩn đoán. Ghi cảnh báo ra stderr, giữ nguyên status và Snapshot. Không suy ra lỗi Collector từ việc cleanup thất bại. Với success, Engine không đọc error, kể cả khi có cảnh báo. Vi phạm cấu trúc không thể xử lý an toàn như status lạ, thiếu module đã chọn hoặc sai dạng danh sách được báo là sự cố thực thi.

## 3. Kiểm tra evidence

- Dùng phép kiểm tra có khóa trước khi kiểm tra null. Không đổi False, 0, chuỗi hoặc tập rỗng thành thiếu giá trị. Xét đầy đủ các khai báo kể cả nhánh any nằm sau nhánh đã có thể đạt.
- Dùng bảng hàm cố định cho string, integer, boolean và array. String giữ nguyên. Integer chỉ nhận int thực hoặc chuỗi ASCII khớp toàn bộ mẫu -?[0-9]+ và chuyển theo cơ số 10. Loại trừ bool. Boolean chỉ nhận bool. Array phải là list. Không diễn giải JSON chứa trong chuỗi. Kiểm tra format, enum và items sau chuyển kiểu. Mode bát phân không vượt 07777. Địa chỉ IP là địa chỉ đã tách cổng và ngoặc.
- Với projection, kiểm tra từng phần tử theo khai báo scalar. Với array trực tiếp, chỉ áp dụng items khi có khai báo. Không loại bản lặp, không đổi thứ tự. Phần tử bắt buộc sai làm hỏng cả trường. Mỗi trường lỗi được ghi một lần cho mỗi rule. Vị trí phần tử được tính từ 0. Không thêm từ điển chứa evidence lỗi.
- Lỗi ghi bằng EvidenceError gồm module, rule_id, field, code, actual, expected_type và message. actual chỉ cho biết dạng dữ liệu, không sao chép giá trị hoặc chuỗi gốc. Mã lỗi phân biệt MISSING_FIELD, NULL_VALUE, INVALID_TYPE, CONVERSION_FAILED, INVALID_FORMAT, INVALID_ENUM, INVALID_ITEM, INCOMPLETE_SCOPE và INCONSISTENT_EVIDENCE.
- Trường bị thiếu hoặc null không được xét tiếp. Một giá trị Boolean sai chính sách, số ngoài ngưỡng hoặc quyết định rejected hợp lệ là đầu vào cho phép so sánh. Chúng không tự tạo lỗi dữ liệu.

### Các giới hạn có thể chứng minh

Theo reading_guide.arrays trong parameters/snapshot_parameters.yaml, Final Snapshot do Pipeline này tạo chỉ biểu thị [] khi đã xác minh tập rỗng. Những nguồn không đủ thường cho null. Kiểm tra các điều kiện phụ dưới đây dựa vào [mapping](../evidence_mapping.csv), [định nghĩa trường](../../parameters/evidence_requirements.csv) và mã Parser. Không dùng riêng trạng thái partial, nội dung lỗi hay việc thấy [] để kết luận một lệnh thất bại.

| Quan sát | Xử lý |
|---|---|
| Tập rỗng đã xác minh, ví dụ gói vắng mặt hay không có file lịch sử | Giữ []. all trên các phần tử và tính duy nhất đều đúng, sau đó xét expected. Điều kiện tồn tại vẫn độc lập. |
| Quyết định theo từng endpoint hoặc tệp SUID/SGID có vị trí null | INCOMPLETE_SCOPE vì chưa có quyết định cho đủ đối tượng. Không suy lý do bỏ trống. |
| File SSH chính có mặt nhưng danh sách file cấu hình rỗng | INCOMPLETE_SCOPE vì danh sách không bao phủ cả file chính mà Parser phải đưa vào. |
| exists và số phần tử của tệp đơn không khớp, configured trái với tập khai báo, hoặc các cột cùng tập không bằng độ dài | INCONSISTENT_EVIDENCE. Loại trường mâu thuẫn khỏi phép so sánh. Không ghép chéo các tập độc lập. |
| Chỉ biết trường bằng null, kể cả khi từng có lỗi lệnh | NULL_VALUE. Không thể xác định nguyên nhân bổ sung từ đây. |

Chỉ áp dụng quan hệ có căn cứ giữa các trường mà rule đã khai báo, không dò dữ liệu ở module khác. Tuổi mật khẩu bị trống không được thay bằng số mặc định. Quyết định phê duyệt, chính sách cục bộ và danh tính tệp không do Engine tự tạo. Nếu nguồn đưa ra một danh sách thiếu nhưng có hình dạng hợp lệ và không cung cấp tín hiệu đối chứng, Engine không thể tự phát hiện phần thiếu đó.

## 4. Điều kiện và kết quả

Bảng so sánh cố định hỗ trợ eq, ne, gt, gte, lte, in, contains, unique, is_empty, mode_subset_of, bits_all_set, is_absolute_path và is_loopback. Dùng operator của Python cho phép so sánh cơ bản. Không ép kiểu expected. contains kiểm tra phần tử đúng bằng token. Kiểm tra quyền bằng tập con bit và mặt nạ bắt buộc. is_loopback xét địa chỉ IPv4 gốc khi IPv6 ánh xạ IPv4. Predicate so với cả expected false.

Thiếu trường hợp lệ làm điều kiện trả False ngay, không gọi phép so sánh và không ghi lỗi lần hai. quantifier all áp dụng phép scalar cho từng phần tử. Nhóm all và any lồng nhau lần lượt xét tất cả hoặc ít nhất một nhánh đúng. Chỉ dừng sớm ở bước này. Kết quả gốc True tương ứng SUCCESS, còn lại FAIL.

results nhóm theo module. Mỗi phần tử chỉ có id, status, reference. errors chứa ba danh sách collector, parser, evidence. Không lặp bản ghi Pipeline theo từng rule. Với FW-005, nếu nhánh đầu deny đạt mà trường chuyển tiếp IPv4 là null thì vẫn phải ghi NULL_VALUE cùng kết quả SUCCESS. Không gắn lỗi vào từng object kết quả.

## 5. Ngoại lệ và ranh giới công khai

Lỗi mà Pipeline đã xử lý tiếp tục theo bảng tại mục 2. Giữ đúng nguồn Collector và Parser, thêm module trên bản sao. Không đưa dữ liệu nội bộ, nội dung mật khẩu hay giá trị sai định dạng vào thông báo lỗi evidence. Ngoại lệ do đọc YAML, sai cấu trúc, lỗi lập trình, so sánh hoặc xuất JSON không sinh FAIL giả. Khi phiên không thể hoàn tất, API truyền lỗi cho caller, CLI phát chẩn đoán riêng qua stderr và kết thúc với mã 3. Không phát hành kết quả một phần như một lần đánh giá thành công. Không bắt KeyboardInterrupt hoặc SystemExit.

Không bổ sung mô-đun báo cáo, khuyến nghị, thông báo, giao diện web hay cơ chế đăng ký toán tử động. Xem [nhật ký quyết định](DECISIONS.md) và [báo cáo kiểm thử](REPORT.md).
