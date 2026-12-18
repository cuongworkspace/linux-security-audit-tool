# Báo cáo triển khai và kiểm thử Rule Engine V1

**Trạng thái COMPLETE cho phạm vi Rule Engine V1 đã duyệt ngày 13/12/2026.** Cả 296 test đều đạt và hai phiên đánh giá thật đều trả đúng tập Rule ID. Trong lần chạy cả năm module, có 37 kết quả FAIL, gồm 14 kết quả do Pipeline SSH ở trạng thái error. Không thể kết luận cả 37 trường hợp là cấu hình sai. Phạm vi kiểm thử không bao gồm xác nhận tuân thủ đầy đủ trên một máy Ubuntu sản xuất.

## 1. Nguồn và phạm vi thay đổi

Dùng bản Project_Audit_Linux_Tool_CLI_Simplified.zip ngày 10/12/2026. SHA-256 của tệp gốc là bd9ccdd3e0011eeec50ca297d4347d70f9ac6ff0911954773e6c0a44e7de1c33. Đã xác nhận 59/59 tệp trong manifest gốc và đối chiếu entry point main.py với bản main rời. Bản bàn giao là gói mã nguồn độc lập. Không có commit hay push lên GitHub.

Tài liệu đối chiếu gồm Master Design & Implementation Prompt, kế hoạch đã duyệt, thiết kế Rule Schema, hai JSON Schema, Rule và Source Registry, docs/Thiet_ke_Parser_Pipeline_Snapshot_V1.md, tài liệu Collector trong docs/collectors, parameters và docs/evidence_mapping.csv. Đã đối chiếu mã thu thập, trích xuất, review, Pipeline, Snapshot, đầu vào CLI và test gốc. Tiêu chí trong Master Prompt thay phần ba trạng thái của thiết kế cũ.

| Module | Trước | Sau | Khóa phân biệt | Cách nhận diện |
|---|---:|---:|---:|---|
| ssh | 14 | 14 | 18 | ssh.yaml |
| users | 6 | 6 | 18 | users.yaml, gồm GRP và USR |
| filesystem | 15 | 15 | 39 | filesystem.yaml |
| firewall | 5 | 5 | 9 | firewall.yaml |
| services | 7 | 7 | 32 | services.yaml |
| Tổng | 47 | 47 | 116 | 47 nguồn tham chiếu |

Registry đã tách đúng theo module. Cả năm tệp rule và sources.yaml giữ nguyên SHA-256. Mỗi ID xuất hiện một lần, nội dung và tham chiếu không đổi. Các trường của từng rule đều thuộc đúng module. Không phát hiện trường hợp cần đọc chéo module. Có 120 cặp rule–trường cho 116 khóa vì FS-013, FS-014 và FS-015 dùng chung hai trường về mount /tmp. [Bảng trước và sau](registry_comparison.csv) và [bảng truy vết](traceability.csv) cho biết từng trường, nguồn, kiểu và phạm vi.

## 2. Cấu trúc mã và quyết định

main.py dùng up_module để chọn Pipeline và tệp rule. Chế độ --assess xuất results và errors. Cách gọi cũ tiếp tục xuất Snapshot. Loader dùng PyYAML safe_load. Phần đánh giá tái sử dụng rule_input và làm việc trên bản sao. Chỉ kiểm tra định nghĩa và tính duy nhất trong giai đoạn phát triển. Xem [thiết kế](DESIGN.md) và [nhật ký quyết định D01–D13](DECISIONS.md).

Người dùng xác nhận kế hoạch 1–7, yêu cầu giữ quyết định đã chốt, kiểm tra trạng thái và không sửa các thành phần nguồn ngoài phạm vi tích hợp. Agent đề xuất cờ --assess, cách xử lý tập lựa chọn rỗng, chẩn đoán bất nhất, cách giảm dữ liệu nhạy cảm và mã thoát 3. Các giải pháp này dùng quyền triển khai đã giao. Nguồn gốc quyết định được ghi riêng trong nhật ký.

Khi success có chẩn đoán, hoặc partial/error không có bản ghi lỗi, main chỉ kiểm tra số lượng và cảnh báo qua stderr. Không tự đổi trạng thái. Engine không đọc danh sách lỗi của success. partial và error gom mỗi danh sách một lần cho mỗi module. Các bản ghi Collector cùng loại có thể giống nhau sau khi bỏ tên tệp riêng tư. Không nhân bản theo số rule và không gộp các lần lỗi khác nhau.

Khi xảy ra lỗi lập trình hoặc sự cố ngoài hợp đồng, CLI báo giai đoạn và loại lỗi rồi thoát 3. Nếu có ngữ cảnh đánh giá, chẩn đoán gồm module và rule. API giữ ngoại lệ gốc để điều tra. Không tạo nhóm lỗi thứ tư hay kết quả FAIL giả. Nội dung JSON được tạo xong trong bộ nhớ trước khi in. Nếu kênh xuất bị đứt trong khi ghi, người nhận phải bỏ dữ liệu chưa hoàn chỉnh.

## 3. Kiểm thử thực tế

Môi trường Debian GNU/Linux 13, Python 3.12.16, UID 1000, PID 1 là codex. PyYAML 6.0.3 và jsonschema 4.26.0. Chạy tại thư mục gốc, không thay cấu hình máy.

| Mốc | Lệnh đã chạy | Đạt | Thất bại | Lỗi test | Bỏ qua |
|---|---|---:|---:|---:|---:|
| Trước sửa | python3 -m unittest discover -s tests -v | 237 | 0 | 0 | 0 |
| Riêng Engine | python3 -m unittest discover -s tests -p 'test_engine*.py' -v | 59 | 0 | 0 | 0 |
| Sau tích hợp | python3 -m unittest discover -s tests -v | 296 | 0 | 0 | 0 |

Nhật ký [trước sửa](runs/baseline.txt), [riêng Engine](runs/engine.txt) và [sau tích hợp](runs/full_suite.txt). 296 là tổng số phương thức test của lần chạy cuối, gồm 237 ca gốc và 59 ca mới. Các vòng lặp subTest không tính thành phương thức riêng.

- 198 test Collector gồm SSH 31, Users 22, Filesystem 82, Firewall 29 và Services 34. 39 test chuẩn hóa, Pipeline, Snapshot và CLI cũ giữ nguyên.
- 11 test Registry kiểm Schema, nội dung, nguồn, Loader, ánh xạ, kết quả toàn bộ, bất biến và đổi thứ tự rule. Ví dụ từ Snapshot Parameters cho 47 SUCCESS. Cả 47 trường hợp thay một đầu vào hợp lệ làm duy nhất rule mục tiêu FAIL, không tạo lỗi evidence. Với toàn bộ trường bị thiếu, vẫn có 47 kết quả và 120 lỗi theo khai báo.
- 18 test Evidence bao phủ 9 mã lỗi, ép kiểu an toàn, định dạng, enum, projection, phần tử rỗng, độ đầy đủ, số lượng và giảm dữ liệu nhạy cảm. 7 test điều kiện bao phủ cả 13 toán tử, giá trị biên, expected false, quantifier, nhóm lồng nhau và FW-005.
- 23 test tích hợp kiểm tra lựa chọn module, cả 32 tổ hợp cờ, lỗi Pipeline, tình huống không nhất quán, bất biến, mã thoát và ngắt phiên. Tiêm ngoại lệ khi nạp rule/nguồn, tạo Snapshot, kiểm tra hợp đồng, kiểm tra evidence, so sánh và tạo JSON. Xác nhận CLI trả 3, stdout rỗng và stderr không chứa nội dung ngoại lệ. KeyboardInterrupt và SystemExit truyền ra ngoài.

Không còn ca bắt buộc nào chưa chạy trong bộ test này. Các kịch bản môi trường thật chưa thực hiện được ghi ở mục 5.

## 4. Kết quả chạy với dữ liệu máy thực

Đã chạy `python3 main.py --assess all --timeout 5` và `python3 main.py --assess ssh users --timeout 5`. Không dùng --review. Cả hai lệnh có stdout JSON đầy đủ và mã thoát 1 vì SSH error. Tập con trả 20 kết quả, 2 SUCCESS, 18 FAIL và 3 lỗi Collector, 0 lỗi Parser, 10 lỗi evidence. Ba module không chọn không xuất hiện.

| Module | Pipeline | SUCCESS | FAIL | Collector | Parser | Evidence |
|---|---|---:|---:|---:|---:|---:|
| ssh | error | 0 | 14 | 1 | 0 | 0 |
| users | partial | 2 | 4 | 2 | 0 | 10 |
| filesystem | partial | 2 | 13 | 11 | 0 | 7 |
| firewall | partial | 0 | 5 | 3 | 0 | 7 |
| services | partial | 6 | 1 | 6 | 0 | 24 |
| Tổng | 5 module | 10 | 37 | 23 | 0 | 48 |

Kết quả [đầy đủ](runs/full.json) và [tập con](runs/subset.json) được kiểm tra theo tập ID, reference và ba nhóm lỗi. [Chạy đối chiếu theo API](runs/pipeline_check.json) với cùng timeout trả đúng dữ liệu của CLI toàn phần, không làm đổi Snapshot. Không có lệch giữa status và số lượng lỗi trong lần kiểm tra này. Đã đếm một lần mỗi lỗi Pipeline theo module.

- 14 rule SSH nhận FAIL trực tiếp do sshd trả 1. Không sinh thêm EvidenceError cho SSH. Không suy nguyên nhân sâu hơn từ mã 1.
- 13 rule FAIL khác có lỗi evidence đi kèm. 10 rule FAIL còn lại thuộc các module vẫn được đánh giá và không có lỗi evidence cho chính rule đó. Sự xuất hiện đồng thời của hai loại lỗi không chứng minh quan hệ nhân quả.
- Cả 48 lỗi evidence trong lần chạy thật là NULL_VALUE. Có 6 rule SUCCESS đi kèm EvidenceError gồm SVC-001, SVC-004, SVC-005, SVC-006, SVC-007 và SVC-008. Nhánh khác của any đã đạt. Không xóa lỗi các trường còn thiếu.

## 5. Giới hạn và việc chưa kiểm thử

1. Đây là môi trường Debian không chạy systemd ở PID 1 và không dùng quyền root. Chưa chạy trên Ubuntu mục tiêu có đầy đủ quyền, dịch vụ, danh mục phê duyệt và review trực tiếp. Chưa xác minh độc lập cấu hình hay mức tuân thủ của máy người dùng.
2. Hai lệnh ss cho IPv4 và IPv6 trả 0 nhưng có cảnh báo thiếu quyền netlink trên stderr. Snapshot không mang thông tin này. Không thể bảo đảm danh sách socket đầy đủ chỉ từ đầu ra công khai, cần xem xét khi diễn giải SVC-003 và SVC-008. Engine không gán lại trạng thái dựa trên phỏng đoán.
3. Bản mapping hiện có 97 khóa đã ánh xạ, 8 khóa ánh xạ một phần và 11 khóa cần chính sách bên ngoài. Giới hạn gồm tuổi mật khẩu trống, umask phụ thuộc luồng shell, danh tính SUID/SGID và binding MTA chưa giải nghĩa. Không bổ sung bằng chứng thay thế.
4. Xác nhận hai biến locale còn thiếu trên một số đường gọi SSH và Users. Không chỉnh Collector, Parser, Admin Review, Pipeline, Snapshot, Registry và test gốc. Không xây Recommendation, Reporter, Notification hay Web Dashboard.
5. Không còn blocker đối với phạm vi Rule Engine đã công bố. Kết luận không bao hàm việc xử lý dứt điểm các hạn chế nguồn dữ liệu.

## 6. Danh sách thay đổi

Xem [danh mục tệp](changes.csv) để có từng đường dẫn. Các tệp đã có được sửa là main.py, README.md và MANIFEST_SHA256.csv. Mã ứng dụng mới nằm ở audit_linux/rule_engine gồm __init__.py, registry.py, evidence.py, conditions.py và engine.py. Hai tệp requirements phân tách phụ thuộc khi chạy và khi kiểm thử. Bốn tệp test_engine trong tests cùng hai fixture kiểm chứng thay đổi. Thư mục docs/rule_engine chứa thiết kế, nhật ký, bảng đối chiếu, log và kết quả thật.
