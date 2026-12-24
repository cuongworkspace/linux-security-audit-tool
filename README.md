# Linux Audit

Công cụ kiểm tra cấu hình cục bộ cho quản trị viên Linux. Mỗi lần chạy tạo một báo cáo HTML mở được khi ngoại tuyến và một tệp JSON cho xử lý tự động. Công cụ đọc cấu hình, đánh giá rule và đưa ra khuyến nghị. Mọi thay đổi cấu hình do quản trị viên thực hiện riêng.

Bộ rule tham chiếu **CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0** và bao phủ 47 kiểm tra đã chọn. Trên hệ điều hành khác, hãy xác minh phạm vi áp dụng trước khi sử dụng kết quả.

| Module | Tên CLI | Số rule |
|---|---|---:|
| SSH | `ssh` | 14 |
| Users & Groups | `users` | 6 |
| Filesystem | `filesystem` | 15 |
| Firewall | `firewall` | 5 |
| Services | `services` | 7 |

## Chạy lần đầu

Trong thư mục chứa `main.py`, dùng Python 3.10 trở lên với `venv` và `pip`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 main.py -b
```

Đường dẫn hai báo cáo xuất hiện trên terminal. Mở tệp `.html` bằng trình duyệt có JavaScript. Dữ liệu nằm trong chính tệp HTML. Việc sửa YAML có hiệu lực ở lần chạy tiếp theo.

Có thể chạy một phần nếu máy thiếu công cụ hoặc quyền truy cập. Các nguồn gồm OpenSSH server, GNU find/stat, findmnt, awk, useradd, dpkg-query, systemctl, ss, sysctl và UFW. Lệnh đọc cấu hình MTA phụ thuộc gói đã cài. Thiếu quyền đọc `/etc/shadow`, thiếu thông tin tiến trình hoặc thiếu dịch vụ có thể khiến một số kiểm tra thiếu bằng chứng. Quét filesystem lớn có thể lâu vì timeout áp dụng cho từng lệnh.

## Chọn phạm vi

```bash
python3 main.py
python3 main.py -b ssh users
python3 main.py -T 60 filesystem
python3 main.py ssh -f /etc/ssh/sshd_config -C user=alice,host=localhost,addr=127.0.0.1
python3 main.py --help
```

| Tùy chọn | Tác dụng |
|---|---|
| `all` hoặc bỏ trống | Chạy cả năm module theo mặc định. Có thể nêu một hoặc nhiều tên module. |
| `-b`, `--batch` | Bỏ qua việc duyệt thủ công, không đọc stdin. |
| `-T`, `--timeout` | Số giây dương cho từng lệnh, mặc định 30. |
| `-C`, `--context` | Ngữ cảnh Match khi đọc cấu hình SSH. |
| `-f`, `--config` | Chỉ định tệp cấu hình cho `sshd -T`. |
| `--sshd` | Chỉ định chương trình sshd cục bộ đáng tin cậy. |
| `--review` | Bắt đầu duyệt trực tiếp khi có terminal tương tác. |
| `--assess` | Chỉ ghi kết quả Rule Engine gồm `results` và `errors` ra stdout. |
| `--snapshot` | Chỉ ghi Snapshot ra stdout. Có thể chứa dữ liệu hệ thống nhạy cảm. |

Các tùy chọn SSH cần có module `ssh`. Hai chế độ xuất stdout không tạo tệp báo cáo. Để lấy Snapshot của riêng SSH, dùng `python3 main.py --snapshot ssh`. Lệnh `python3 main.py ssh` tạo báo cáo.

## Duyệt bằng chứng

Khi chạy trên terminal, chương trình hỏi một lần trước khi thu thập. Chọn `y` để xem từng bằng chứng đủ điều kiện. Với mỗi mục, dùng `a` để chấp thuận, `r` để từ chối hoặc Enter để bỏ qua. Enter ở câu hỏi đầu phiên, `-b` và phiên không có terminal đều bỏ qua việc duyệt.

- Chỉ duyệt khi đã đối chiếu chính sách và phạm vi quan sát. Dữ liệu xem trực tiếp trên terminal có thể chứa thông tin nội bộ.
- Với SUID/SGID, hãy tự xác minh mục đích và tính toàn vẹn gói. Tool so sánh danh tính và metadata tệp quanh từng quyết định. Nếu tệp thay đổi, quyết định đó bị bỏ qua.
- Các phê duyệt về vai trò máy hoặc giữ gói phụ thuộc cần nguồn chính sách ngoài máy. Khi chưa có nguồn, các trường này giữ `null`. Tool không suy ra sự chấp thuận từ việc đã cài gói.

## Đọc kết quả

Tệp nằm trong `reports/` dưới thư mục đang chạy lệnh, với tên `audit_results_<os>_<version>_<datetime>.json` và `.html`. Thời gian dùng UTC. Chỉ tài khoản tạo tệp có quyền đọc theo mode `0400`. Dùng thư mục làm việc riêng trên filesystem Linux hỗ trợ hard link. Báo cáo có thể chứa hostname, phiên bản hệ thống và cấu hình được phép hiển thị. Hãy kiểm tra trước khi chia sẻ.

1. Xem **Pipeline** và **Module errors** để biết Collector hay Parser gặp vấn đề ở đâu.
2. Lọc theo module, kết quả, mã rule hoặc số mục CIS. **Success rate** bằng số rule SUCCESS chia tổng số rule đã chạy. **Error count** đếm các bản ghi lỗi nên có thể khác số rule FAIL.
3. Chọn **Rule info** để xem khuyến nghị, điều kiện và nguồn. **ALL** yêu cầu mọi nhánh đạt. **ANY** chỉ cần một nhánh đạt. **Expand** mở các mảng dài.
4. Chọn **Diagnostics** để xem lỗi bằng chứng. FAIL có thể do thiếu dữ liệu. Một nhánh ANY khác vẫn có thể giúp rule đạt dù có lỗi bằng chứng. Nếu module ở trạng thái error, engine bỏ qua đối chiếu và trả FAIL cho các rule của module đó.
5. **Export CSV** tải toàn bộ rule khớp bộ lọc, bao gồm cả các trang chưa mở. **Run details** cho biết hệ điều hành, thời gian và tùy chọn phiên.

| `actual_state` | Ý nghĩa |
|---|---|
| `VALUE` | Giá trị đã kiểm tra kiểu, có thể hiển thị. |
| `NULL` | Có trường nhưng chưa có quan sát hoặc quyết định. |
| `MISSING` | Không có trường để so sánh, bao gồm trường hợp module lỗi. |
| `INVALID` | Kiểu, định dạng, tập giá trị hoặc phạm vi bằng chứng không hợp lệ. |
| `REDACTED` | Giá trị đã được dùng để đánh giá và được ẩn trong báo cáo. |

JSON chứa `metadata`, `summary`, `results` theo module và `errors` theo nhóm. Mỗi rule có `condition_tree` tham chiếu các khóa `C1`, `C2`… trong `conditions` của chính rule đó. Một trường có thể được so sánh nhiều lần. `matched` bằng `null` khi thiếu dữ liệu để so sánh. Đối chiếu [schema báo cáo](registry/schemas/report.schema.json) khi tích hợp.

## Mã thoát

| Mã | Diễn giải |
|---|---|
| 0 | Các pipeline được chọn chạy thành công. Vẫn có thể có rule FAIL hoặc lỗi evidence. |
| 1 | Có module lỗi. Nếu phiên hoàn tất, kết quả các module đã chọn vẫn được ghi. |
| 2 | Có module partial và không có module error. Sai cú pháp CLI cũng trả 2 kèm hướng dẫn trên stderr. |
| 3 | Lỗi thực thi, registry hoặc ghi báo cáo. Xem giai đoạn lỗi trên stderr. |

Thông báo `[SUCCESS]` cạnh đường dẫn xác nhận tệp đã được lưu. Đọc `summary` để biết kết quả kiểm tra.

## Kiểm thử và bảo trì

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m unittest discover -s tests -v
python3 tests/verify_host.py
```

Lệnh cuối chạy năm module ở chế độ batch trên máy hiện tại, kiểm tra schema, quyền tệp, cặp JSON/HTML, mã thoát và số liệu trong thư mục tạm rồi dọn tệp. Khi kiểm tra báo cáo thành công, lệnh giữ lại mã thoát của pipeline. Lỗi kiểm tra báo cáo trả 3.

- [Rule schema](registry/schemas/rule.schema.json) mô tả các điều kiện ở [registry/rules](registry/rules).
- [Source schema](registry/schemas/source.schema.json) mô tả [sources.yaml](registry/sources.yaml). Tra `reference` để lấy nguồn và số mục CIS.
- [Recommendation schema](registry/schemas/recommendation.schema.json) mô tả [khuyến nghị theo module](registry/recommendations). Dùng cùng Source ID để lấy nội dung khuyến nghị. [Nhãn báo cáo](parameters/report_labels.json) lưu tên ngắn và trang bắt đầu phần khắc phục.
- [Evidence mapping](parameters/evidence_mapping.csv) và [Snapshot parameters](parameters/snapshot_parameters.yaml) mô tả dữ liệu đầu vào. [Trường cần duyệt](parameters/admin_review_fields.csv) và [trường chính sách](parameters/local_policy_fields.csv) nêu phạm vi phê duyệt.
- Sau khi thay đổi registry, đối chiếu điều kiện, nguồn, nhãn và khuyến nghị trước khi cập nhật mã băm trong `tests/fixtures/original_registry.json`. Chạy lại toàn bộ test.
