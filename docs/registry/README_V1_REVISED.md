# Rule Registry V1 Revised

Ngày 14/11/2026 — Linux Security Configuration Assessment Tool

**47 rule, 47 source, 116 evidence key logic.** Bản này đối chiếu với DESIGN_V1_EXPANDED.md bạn cung cấp và gộp bộ Expanded 54 rule theo quy tắc một recommendation → tối đa một rule.

## Đọc trước

1. **DESIGN_COMPARISON.md**: những gì thay đổi, bảy nhóm rule gộp và các lựa chọn cần review.
2. **DESIGN_V1_REVISED.md**: đặc tả thống nhất của schema, evidence check, AND/OR, operator và validation.
3. Các file rule và **source_registry_v1.yaml**.
4. **Evidence_Requirements_V1_Revised.csv**: đầu vào cần xây collector/normalizer, chưa mapping output hiện tại.

## Năm file rule

| File | Expanded | Revised |
| --- | ---: | ---: |
| ssh_rule_v1.yaml | 16 | 14 |
| user_group_rule_v1.yaml | 10 | 6 |
| firewall_rule_v1.yaml | 5 | 5 |
| filesystem_rule_v1.yaml | 15 | 15 |
| service_rule_v1.yaml | 8 | 7 |
| **Tổng** | **54** | **47** |

Mỗi rule có đúng id, title, evidence_requirements, security_conditions, reference. Không thêm metadata ngoài phạm vi đã thống nhất.

## Những thay đổi chính

- Bỏ profiles khỏi source; mỗi source đúng bốn property: document, version, recommendation, title. Không có page/file.
- Giữ Source ID; giữ ID canonical khi gộp, không đánh lại để liền số.
- Gộp SSH access/banner, bốn cặp password-aging và Apache/NGINX. Toàn bộ atomic condition, threshold và evidence declaration cũ được bảo toàn.
- Evidence được kiểm theo field của nhánh cần xét. Với any: PASS + lỗi evidence = PASS; FAIL + lỗi evidence = ERROR_EVIDENCE.
- Với all, dự thảo giữ đủ evidence cho mọi nhánh con: FAIL + lỗi evidence = ERROR_EVIDENCE. Đây là lựa chọn project cần review.
- Condition comparator chỉ trả PASS/FAIL; ERROR_EVIDENCE xuất phát từ check evidence. Không thêm runtime status khác.

## File hỗ trợ

| File | Nội dung |
| --- | --- |
| source_registry_v1.yaml | 47 recommendation đã đối chiếu, không profiles/page/file |
| rule_schema_v1_revised.json | JSON Schema của định nghĩa rule, không phải snapshot |
| source_schema_v1_revised.json | JSON Schema của Source Registry bốn property |
| Rule_Consolidation_V1.csv | 54 Expanded Rule ID → 47 Revised Rule ID |
| Legacy_Rule_Migration_V1.csv | 44 prototype ban đầu + ba control giữ lại → Revised ID; có audit method |
| Evidence_Requirements_V1_Revised.csv | 116 logical key, kiểu, nguồn, scope và rule sử dụng |
| Validation_Cases_V1_Revised.csv | Static tests, abstract semantics, atomic checks và runtime design cases |
| DESIGN_COMPARISON.md | So sánh design và lý do quyết định |
| DESIGN_V1_REVISED.md | Rule Schema Specification V1 Revised |

CSV dùng UTF-8 BOM để đọc tiếng Việt trong công cụ bảng tính. Cột historical_redesign_notes trong migration giữ ghi chú lịch sử của Expanded; không dùng mô tả “tách rule” ở cột đó để suy cấu trúc Revised.

## Kiểm tra đã thực hiện

| Nhóm kiểm tra | Kết quả |
| --- | --- |
| YAML, schema và semantic validation của bộ registry | Đạt |
| Source title/document/version/recommendation so với tài liệu đã cung cấp | 47/47 khớp |
| Mỗi recommendation tối đa một rule, mỗi reference tồn tại | Đạt, 47 source đều được dùng |
| Bảo toàn atomic predicates khi gộp | Đạt cho toàn bộ 47 recommendation |
| Static definition tests | 56/56 đạt, gồm accept/reject dự kiến |
| Bảng logic AND/OR trừu tượng | 18/18 đạt |
| Phép bitmask và IP nguyên tử | 12/12 đạt |
| Runtime assessment cases | 56 trường hợp đã thiết kế, chưa chạy |

Test logic trừu tượng chỉ kết hợp trạng thái mẫu; test nguyên tử chỉ kiểm ngữ nghĩa bit/IP. Chúng không thực thi YAML trên host và không phải Rule Engine đã triển khai. JSON Schema vẫn cần semantic validation khi load registry.

## Nguồn và giới hạn

Căn cứ: [CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0 — PDF đã cung cấp](https://chatgpt.com/library?file_id=libfile_05b0aa4f3a3c8191bf3de057be2fff96&account_id=personal). Source title và recommendation dùng nội dung tài liệu; không tự tạo mã control. Lần chỉnh này không thêm requirement mới.

Chưa mapping JSON hiện tại, chưa sửa collector/parser, chưa đánh giá máy Linux. Evidence CSV đánh dấu NEEDS_EVIDENCE vì chưa verify đầu ra collection trong lần chỉnh này; đây là trạng thái nghiên cứu, không phải verdict host. Các review/policy requirement cần đầu vào thật, không được tự mặc định approved.

Chưa chọn profile L1/L2 hoặc thiết kế chi tiết provenance/completeness/error class. Đọc phần giới hạn trong DESIGN_V1_REVISED.md trước khi triển khai.
