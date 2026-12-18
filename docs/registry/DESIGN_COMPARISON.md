# Đối chiếu design và Rule Registry V1 Revised

Project: Linux Security Configuration Assessment Tool  
Ngày: 14/11/2026

## 1. Kết quả đối chiếu

Bản Revised có **47 rule, 47 source và 116 evidence key logic**. Cơ sở chỉnh sửa là file `DESIGN_V1_EXPANDED.md` bạn cung cấp, đối chiếu với bộ Expanded gồm 54 rule. Đây là registry để review; chưa triển khai Rule Engine hoặc đổi output JSON.

| Nội dung | Bộ Expanded trước đó | Design bạn cung cấp | Áp dụng trong bản Revised |
| --- | --- | --- | --- |
| Rule–recommendation | Có nhiều subrule cùng recommendation | Tối đa một rule cho một recommendation | Gộp bảy cặp; còn 47 rule |
| Nội dung một rule | Có subcheck tách riêng | Mọi điều kiện của recommendation nằm trong một rule | Giữ đủ condition cũ trong cùng cây `all/any` |
| Rule title | Mô tả subcheck | Đại diện recommendation | Dùng đúng source title; đây là quy ước của project |
| Source properties | Có `profiles` | Bỏ `profiles`, không có `page/file` | Đúng bốn property: `document`, `version`, `recommendation`, `title` |
| Source ID | Đã có ID ổn định | Giữ ID nếu recommendation không thay đổi | Giữ toàn bộ 47 Source ID |
| Evidence gate | Kiểm mọi field trước khi so sánh | Ghi chú mới yêu cầu check theo nhánh OR | Mỗi evidence entry là check độc lập, condition liên kết bằng `field` |
| `any` | PASS vẫn có thể bị chặn vì nhánh khác thiếu evidence | Chỉ cần A hoặc B | Nhánh có evidence hợp lệ và condition PASS đủ để OR PASS |
| `all` | Mọi evidence phải hợp lệ | Chưa có quy tắc thay đổi rõ | Tạm giữ đủ evidence cho mọi nhánh con; có lỗi thì ERROR_EVIDENCE |
| Field path | Logical key | Không tên file literal, không fixed index | Giữ các giới hạn, tối đa một `[*]` |
| Kiểu dữ liệu | `as/format/enum/items` ở evidence | Giữ declaration | Không thêm type vào condition, không sửa string SSH tại nguồn |
| Runtime result | ERROR_EVIDENCE, PASS, FAIL | Error class thuộc engine | Không thêm error metadata/status vào rule |
| Output hiện tại | Chưa mapping | Rule định hướng collection sau | Evidence CSV là hợp đồng đầu vào dự kiến, đánh dấu NEEDS_EVIDENCE |

## 2. Hai điểm cần diễn giải rõ

Đầu phần 2 của file bạn gửi vẫn nói phải chuẩn bị mọi evidence, kể cả nhánh `any` không dùng. Ghi chú “Thiết kế lại” ngay sau đó yêu cầu check theo A OR B. Bản Revised ưu tiên **ghi chú chỉnh sửa mới**, bỏ gate toàn cục khỏi đặc tả cuối.

“Chỉ cần check A hoặc B” được hiểu là **evidence của một nhánh hợp lệ và condition của nhánh đó PASS**. Check dữ liệu A thành công nhưng condition A FAIL chưa đủ để kết luận OR; cần xét B.

| A | B | `any(A, B)` |
| --- | --- | --- |
| PASS | Không có evidence dùng được | PASS |
| FAIL | Không có evidence dùng được | ERROR_EVIDENCE |
| FAIL | FAIL | FAIL |

Comparator vẫn chỉ trả PASS/FAIL. ERROR_EVIDENCE do phần check evidence sinh ra; bộ điều phối kết hợp các nhánh để xác định kết quả rule. Không yêu cầu comparator xử lý collection error.

Một `[*]` là giới hạn biểu diễn V1: chưa định nghĩa nested collection hoặc tương quan giữa các record. Nhiều wildcard không tự gây “xung đột”; vấn đề là cần thêm semantics và validation. Bộ hiện tại chưa cần phần mở rộng đó.

## 3. Gộp rule và giữ truy vết

| Expanded Rule ID | Revised Rule ID | Recommendation | Nội dung giữ trong một rule |
| --- | --- | --- | --- |
| SSH-003 + SSH-004 | SSH-003 | 5.1.5 | Access directive và review local policy |
| SSH-005 + SSH-006 | SSH-005 | 5.1.6 | Banner path/existence và review nội dung |
| USR-002 + USR-003 | USR-002 | 5.4.1.1 | Maximum age của default/account và policy review |
| USR-004 + USR-005 | USR-004 | 5.4.1.2 | Minimum age của default/account và policy review |
| USR-006 + USR-007 | USR-006 | 5.4.1.3 | Warning age của default/account và policy review |
| USR-008 + USR-009 | USR-008 | 5.4.1.5 | Inactive lock của default/account và policy review |
| SVC-001 + SVC-002 | SVC-001 | 2.1.19 | Apache và NGINX; giữ OR trong từng nhóm con |

Không đánh lại toàn bộ ID cho liền số. `Rule_Consolidation_V1.csv` ghi đủ 54 ID cũ sang 47 ID canonical. Mọi atomic predicate, threshold và evidence declaration của bộ Expanded được kiểm tra bảo toàn khi gộp.

Các group cùng loại lồng trực tiếp được làm phẳng, ví dụ any(A, any(B, C)) thành any(A, B, C). Giữ nested group ở nơi cần kết hợp AND với OR, tránh thêm tầng chỉ vì cách các subrule cũ được viết.

`Legacy_Rule_Migration_V1.csv` nối tiếp truy vết 44 prototype ban đầu và ba control giữ từ gói trước. Cột `historical_redesign_notes` là ghi chú lịch sử; mô tả việc tách subcheck trong cột đó không phải cấu trúc Revised hiện hành.

## 4. Lợi ích và chi phí

| Quyết định | Lợi ích | Chi phí / trường hợp cần lưu ý |
| --- | --- | --- |
| Một recommendation → một rule | Verdict bao gồm mọi điều kiện đã mô hình hóa của recommendation | Cây dài hơn; SVC-001 chứa hai nhóm con |
| Check theo `field` | Dùng lại check cho nhiều comparison, không lặp cây evidence | Engine cần điều phối nhánh và cache trong cùng lần đánh giá |
| OR bỏ nhánh không cần | Package absent đã xác minh có thể PASS dù thiếu unit state | FAIL + lỗi evidence ở nhánh còn lại không được coi là FAIL |
| AND cần đủ evidence | Không bỏ qua phần bắt buộc khi một phần khác đã FAIL | FAIL + ERROR_EVIDENCE vẫn là ERROR_EVIDENCE |
| Bỏ `profiles` | Source gọn đúng phạm vi hiện tại | Chưa chọn tập L1/L2 hoặc kết luận theo profile |
| Giữ `as` ở evidence | Cast số tường minh, không sửa dữ liệu SSH gốc | Engine sau cần thực hiện hợp đồng cast/validate này |

Quy tắc AND là **quyết định dự thảo của project**, không phải yêu cầu CIS. Nếu sau này chọn FAIL ưu tiên hơn lỗi evidence trong AND, đổi bảng logic và test tương ứng; không cần đổi năm field gốc của YAML.

## 5. Phạm vi hoàn thành

- Năm file YAML rule, một Source Registry bốn property, hai JSON Schema cho định nghĩa.
- Bảng truy vết rule, hợp đồng evidence và test thiết kế.
- Đặc tả thống nhất tại `DESIGN_V1_REVISED.md`.
- Validation cấu trúc/tham chiếu, quan hệ recommendation và bảo toàn condition; kiểm tra bảng logic abstract, bitmask và IP.

Chưa chạy assessment trên host, chưa xác nhận collector/normalizer cung cấp 116 evidence key và chưa thiết kế error class chi tiết. NEEDS_EVIDENCE là trạng thái nghiên cứu hợp đồng đầu vào, không phải status runtime thứ tư.
