# Design Decision Log — Rule Engine V1

Ngày 13/12/2026. Người dùng cho phép thực hiện giai đoạn 1–7 và sử dụng đề xuất phù hợp trong phạm vi V1. Quyền đó không biến mọi đề xuất thành quyết định đã được người dùng duyệt riêng.

- USER_DESIGNED áp dụng cho chỉ dẫn trực tiếp của người dùng có căn cứ về nguồn gốc.
- AI_PROPOSED + USER_APPROVED áp dụng khi người dùng xác nhận đề xuất cụ thể.
- AI_DELEGATED đánh dấu chi tiết được giao cho Agent quyết định.
- AI_PROPOSED đánh dấu giải pháp Agent đề xuất. Các giải pháp mới dưới đây được áp dụng theo quyền đã giao, chưa có xác nhận riêng từng chi tiết.

## Quyết định có nguồn gốc xác định

| ID | Nguồn gốc | Căn cứ và quyết định | Cách kiểm chứng |
|---|---|---|---|
| D01 | USER_DESIGNED | Yêu cầu khi duyệt ngày 13/12. Giữ các quyết định đã chốt, chỉ tích hợp ở nơi cần thiết, không suy đoán dữ liệu và không xây bốn thành phần hạ nguồn. | Đối chiếu SHA-256 tất cả tệp cũ và danh sách thay đổi. |
| D02 | AI_PROPOSED + USER_APPROVED | Kế hoạch 8 trang, phương án 2 được chọn. Thực hiện cả bảy giai đoạn và chín nhóm kiểm thử. | Báo cáo, bảng đối chiếu và log lần chạy. |
| D03 | USER_DESIGNED | Nhật ký Pipeline D01, D12 và yêu cầu V1 mục 4, 9. main điều phối, Engine nhận Snapshot theo module. | Kiểm thử 5 Pipeline với Collector mô phỏng và lần chạy CLI thực. |
| D04 | AI_DELEGATED | Theo D12 của thiết kế Pipeline, dùng lại rule_input để sao chép dữ liệu và đưa lỗi lên một lần. Hàm snapshot đã nhận selection, nên không cần sửa file đó. | Kiểm tra bất biến dữ liệu, lỗi không lặp và module error bỏ qua hai bước kiểm tra. |
| D05 | AI_DELEGATED | Mục 5 giao lựa chọn mặc định. up_module bật cả năm module. Tập cờ rỗng hoặc toàn False là phiên rỗng. Tên không hợp lệ hoặc cờ khác Boolean bị từ chối. | 32 tổ hợp, kiểm tra không chạy Pipeline và không mở YAML khi tắt hết. |
| D06 | AI_PROPOSED | Thêm --assess vào main, giữ cú pháp cũ để xuất Snapshot. Tên module gõ rõ ghi đè lựa chọn mặc định. Trùng tên chạy một lần theo thứ tự đăng ký. | Kiểm thử CLI cũ, tùy chọn SSH, một hoặc nhiều module. |
| D07 | AI_PROPOSED | Không chia lại năm tệp đã tách chính xác. Đọc YAML an toàn bằng PyYAML, thư viện jsonschema chỉ dùng trong kiểm thử phát triển. | Bản băm Registry, liên kết nguồn, JSON Schema và kiểm tra thẻ YAML ngoài dữ liệu. |
| D08 | AI_DELEGATED | Mục 11.4 giao cách nhận diện thiếu phạm vi và mâu thuẫn. Chỉ dùng quan hệ chứng minh được trong từng rule. Mảng rỗng của trường công khai theo cam kết Pipeline, không áp dụng mặc định cho khóa lạ. | Tệp đơn, inventory SSH, hai cột cùng tập, tập độc lập, review theo vị trí và mẫu không có hợp đồng. |
| D09 | AI_PROPOSED | INCOMPLETE_SCOPE cho thiếu quyết định theo từng đối tượng hoặc inventory rỗng bỏ sót file chính đã xác nhận. INCONSISTENT_EVIDENCE cho số phần tử trái với exists, configured hoặc các cột cùng tập. Không tự điền aging hay policy. | test_engine_evidence.py và phần giới hạn trong DESIGN.md. |
| D10 | AI_DELEGATED | Hợp đồng lỗi ở mục 12 và 15. Ghi một lỗi mỗi trường trong từng rule, nêu chỉ số phần tử đầu tiên vi phạm. actual chỉ mô tả kiểu. Lỗi Collector giữ tên nguồn và loại lỗi an toàn, lỗi Parser giữ phạm vi, loại và thông báo công khai. | Kiểm tra chuỗi đánh dấu nhạy cảm, không đổi bản gốc, lỗi cùng khóa ở nhiều rule. |
| D11 | AI_PROPOSED | Chỉ đếm độ dài danh sách tại ranh giới main để phát hiện lệch status. Cảnh báo qua stderr, không tự sửa status, không chuyển lỗi của success vào Engine. Đối với partial/error, giữ đủ lỗi theo module. | Ba trường hợp bình thường, bốn tổ hợp lệch, test cấm Engine truy cập error của success. |
| D12 | AI_PROPOSED | Ngoại lệ ngoài hợp đồng chấm dứt phiên chưa hoàn tất. Giữ nguyên ngoại lệ gốc cho API. CLI chỉ in giai đoạn, định danh có sẵn và lớp lỗi. Mã 3 riêng tránh lẫn với mã 1 của Pipeline. | Mô phỏng lỗi Loader, Snapshot, hợp đồng Pipeline, evidence, phép so sánh và JSON. |
| D13 | AI_PROPOSED | Dùng ví dụ tham số làm fixture hợp lệ, tách các trường hợp vi phạm chính sách vào tệp riêng. Không đưa dữ liệu mô phỏng vào runtime. | 47 rule đạt trên ví dụ chuẩn, 47 lần thay đổi đơn lẻ chỉ làm rule mục tiêu FAIL. |

## Các yêu cầu ràng buộc được giữ theo Master Prompt

Đây là các quyết định đã chốt trong nguồn ngày 13/12. Những mục không ghi ai đề xuất ban đầu được giữ theo nguồn, không gán lại tác giả.

| Mục | Quy định ưu tiên | Ảnh hưởng đến tài liệu cũ |
|---|---|---|
| 5–7 | Chỉ chạy module bật, lên danh mục theo tệp, giữ Rule ID, title, điều kiện và reference. | Không suy module theo tiền tố hay sửa cấu trúc rule. |
| 8–12 | Với success/partial, kiểm tra mọi khai báo trước khi xét điều kiện. Với error vẫn trả đủ FAIL. | Thay cách bỏ qua toàn bộ kết quả khi Pipeline lỗi và cách chỉ xét evidence của nhánh cần dùng. |
| 13–14 | Giá trị Boolean, lỗi evidence khiến điều kiện tương ứng trả False. any vẫn có thể đạt. | Không sử dụng bảng ba trạng thái trong bản Registry cũ. |
| 15–17 | Kết quả có id, status, reference. Chỉ SUCCESS hoặc FAIL. Ba danh sách lỗi độc lập. | Không dùng PASS hoặc ERROR_EVIDENCE làm trạng thái công khai. |
| 18–21 | Giữ giới hạn V1, ưu tiên thiết kế đơn giản, không thay đổi cấu hình máy khi kiểm thử. | Không xây Reporter, Recommendation, Notification hoặc Web Dashboard. |

## Các vấn đề kế thừa

Bản ngày 10/12 chứa triển khai SSH stat có thêm device/inode, Users dùng useradd, Firewall dùng ip_forward và default_forward_policy. Các phương án cũ khác những nguồn này không được áp dụng ngược vào Collector trong lần tích hợp. Đối với MTA và Filesystem, giữ hồ sơ nguồn gốc ở docs/collectors và các mục D09–D10 của bản Pipeline. Không có phê duyệt mới nào về cách diễn giải nguồn thu thập trong đợt này.

Đã kiểm tra trực tiếp yêu cầu locale. SSH chỉ đặt LC_ALL=C cho stat. Users chưa đặt cả hai biến cho từng lệnh. Ba Collector còn lại đặt LC_ALL=C và LANGUAGE=C. Đây là việc còn mở ngoài phạm vi sửa mã của Rule Engine.
