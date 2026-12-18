# Project Audit Linux Tool

Rule Engine V1 đánh giá các module SSH, Users & Groups, Filesystem, Firewall và Services từ Final Snapshot. Mỗi rule có đúng một kết quả SUCCESS hoặc FAIL. Lỗi thu thập, trích xuất và kiểm tra dữ liệu được giữ riêng.

## Chạy từ thư mục dự án

Dùng Python 3.10 trở lên trên GNU/Linux với công cụ hệ thống phù hợp. Cài PyYAML cho chế độ đánh giá. Bộ test phát triển còn cần jsonschema.

```bash
python3 -m pip install -r requirements.txt
python3 main.py --help
python3 main.py --assess all --timeout 5
python3 main.py --assess ssh users
python3 main.py --assess firewall
python3 main.py --assess ssh --review
```

Khi không chỉ định module, lệnh `python3 main.py --assess` dùng các cờ Boolean trong `up_module` ở main.py. Mặc định bật cả năm. Có thể dùng tên cụ thể hoặc all để ghi đè cho một lần chạy. Nếu tắt hết, Engine không thu thập hay nạp Registry và trả kết quả rỗng. Dùng --review khi cần tương tác duyệt các bằng chứng đang có. Không có phê duyệt mặc định.

Cách gọi cũ `python3 main.py all` hoặc `python3 main.py ssh` vẫn xuất Snapshot. Không ghi Snapshot ra tệp trung gian khi đánh giá. Xem --help để truyền --config, --sshd và --context cho SSH.

| Mã thoát | Nghĩa |
|---|---|
| 0 | Các Pipeline đã chọn đều success hoặc không chọn module nào. Các rule vẫn có thể FAIL. |
| 2 | Ít nhất một Pipeline partial và không có error. Lỗi cú pháp CLI cũng dùng mã 2 kèm hướng dẫn trên stderr. |
| 1 | Ít nhất một Pipeline error. Nếu phiên hoàn tất, stdout vẫn chứa đủ kết quả của các module đã chọn. |
| 3 | Phiên bị gián đoạn vì lỗi thực thi. Xem stderr. Không sử dụng dữ liệu chưa ghi xong. |

Một rule FAIL có thể do cấu hình không đạt hoặc thiếu dữ liệu để chứng minh đạt. Một rule SUCCESS vẫn có thể có lỗi ở nhánh any khác. Xem cả ba danh sách lỗi trước khi diễn giải. Kết quả phụ thuộc vào quyền đọc, chương trình có sẵn, chính sách ngoài máy và quyết định của người duyệt.

## API

```python
from audit_linux.snapshot import snapshot
from audit_linux.rule_engine import check_pipeline_consistency, run_rule_engine

selected = ("ssh", "users")
data = snapshot(selection=selected)
check_pipeline_consistency(data, selected)
output = run_rule_engine(data)
```

Khi gọi trực tiếp, chỉ truyền Final Snapshot do Pipeline tạo với khóa nguyên văn. Nếu truyền bộ rule đã nạp sẵn, module trong bộ rule xác định phạm vi. Ngoại lệ phiên chưa hoàn tất được truyền tới caller, không chuyển thành kết luận audit.

## Kiểm thử

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m unittest discover -s tests -p 'test_engine*.py' -v
python3 -m unittest discover -s tests -v
```

Bộ gốc có các ca tích hợp phụ thuộc môi trường Linux. Xem lý do skip của máy đang chạy. Các fixture trong tests và tham số ví dụ không phải dữ liệu audit thực tế. Nếu thay đổi Registry trong phiên bản sau, kiểm tra khác biệt với mốc ngày 10/12 trước khi cập nhật fixture đối chiếu.

## Tài liệu và mã

- [Thiết kế Rule Engine V1](docs/rule_engine/DESIGN.md), [nhật ký quyết định](docs/rule_engine/DECISIONS.md) và [báo cáo triển khai](docs/rule_engine/REPORT.md).
- [Đối chiếu 47 rule](docs/rule_engine/registry_comparison.csv), [liên kết rule với từng trường](docs/rule_engine/traceability.csv) và [ví dụ kết quả thực tế](docs/rule_engine/runs/full.json).
- `audit_linux/rule_engine/` chứa Loader, kiểm tra evidence, phép so sánh và điều phối. `audit_linux/snapshot.py` cung cấp MODULES, snapshot và rule_input. main.py là điểm vào CLI.
- `registry/rules/` có năm YAML. `registry/sources.yaml` dùng chung. Schema và catalog trong parameters phục vụ phát triển. Chú thích ba trạng thái trong tệp cũ đã được thay thế bởi quy định trong DESIGN.md. Nội dung Registry giữ nguyên từng byte.
- [Thiết kế Pipeline](docs/Thiet_ke_Parser_Pipeline_Snapshot_V1.md) và [bảng đổi đường dẫn lịch sử](docs/file_migration.csv) mô tả giai đoạn trước. Log mới nằm tại docs/rule_engine/runs. MANIFEST_SHA256.csv liệt kê các tệp trong gói trừ chính nó.
