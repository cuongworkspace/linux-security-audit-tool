# Project Audit Linux Tool — Baseline V1 (10/12/2026)

**Trạng thái: PARTIAL IMPLEMENTATION.** Gói tập hợp các nguồn đã khôi phục được của project, không phải Git checkout. Mã nguồn Collector, Parser, Pipeline, CLI và tests giữ nguyên từng byte từ `Audit_Linux_Parser_Pipeline_Snapshot_V1.zip` (09/12/2026). Không thay đổi Rule YAML, evidence key hay semantics để làm cho các nguồn khớp nhau. Không tuyên bố đây là toàn bộ repository trên máy của bạn.

## Đọc theo thứ tự

1. `docs/Thiet_ke_Parser_Pipeline_Snapshot_V1.md` — bản đối chiếu và triển khai 09/12; contract thực tế, mapping, provenance, giới hạn. Ưu tiên hơn các tài liệu Collector/Parser cũ đối với interface trong gói này.
2. `registry/` — 5 Rule YAML (47 rule) và source registry/schema của Rule Registry V1 Revised. `docs/registry/DESIGN_V1_REVISED.md` giải thích thiết kế rule; điểm nối Snapshot mới đọc module-scoped data theo tài liệu 09/12. Các bảng migration/comparison trong `docs/registry` chỉ phục vụ truy vết, không phải nguồn để đổi rule.
3. `parameters/snapshot_parameters_v1.csv` và `.yaml` — bản tổng hợp field. `docs/registry/Evidence_Requirements_V1_Revised.csv` — catalog yêu cầu đầu vào gốc. `docs/Evidence_Mapping_V1.csv` — mapping 116 key với code thực tế. Phân biệt định nghĩa key và evidence thực sự có thể thu thập.
4. `parameters/admin_review_fields_v1.csv` — 8 key có origin `manual_review`; trích nguyên bản từ Evidence Requirements, không thêm rule. `parameters/local_policy_fields_v1.csv` — 11 key có origin `local_policy` (không đồng nhất với review trực tiếp).
5. `docs/collectors/` — báo cáo triển khai Filesystem và Services ngày 08/12. `docs/reports/` — PDF tổng kết tuần, chỉ dùng cho báo cáo tiến độ.
6. `audit_v1.py`, `*_collector.py`, `command_ids.py`, `v1/`, `tests/` — bản mã và test đang có; `v1/pipeline.py` chứa phần điều phối review, cleanup và snapshot.

## Contract đang dùng

Raw `{status, data, error}` -> Parser `{data, diagnostics}` (parser errors truyền riêng vào danh sách do Pipeline sở hữu) -> Admin Review nếu cần -> cleanup -> module result `{status, data, error: {collector: [], parser: []}}` -> Final Snapshot phân chia theo module: `ssh`, `users`, `filesystem`, `firewall`, `services`. Dữ liệu evidence dùng key phẳng chính thức, giữ nguyên projection. `None`/null không đồng nghĩa False. Enum review theo Registry là `approved`, `rejected`; bỏ qua hoặc chưa đủ dữ liệu thì null. Không để raw/tmp/diagnostics đi vào snapshot. Không thêm nhóm lỗi review thứ ba. Rule Engine đầy đủ chưa triển khai trong gói này.

## Điểm cần đối chiếu với bản chốt

- Locale SSH và Users chưa áp dụng đồng nhất `LC_ALL=C`, `LANGUAGE=C` trên mọi subprocess. Đây là công việc còn mở, không được coi là đã hoàn thành.
- SSH source hiện hành dùng stat `%d %i %F` và kiểm tra identity; khác quyết định thảo luận trước về `%F` đơn thuần. Firewall source có 5 nguồn UFW, package, service, IPv4 forwarding, default forward policy; khác phương án thảo luận iptables/nft. Users dùng `useradd` cho INACTIVE, không phải sudoers. Tài liệu 09/12 mô tả các lựa chọn trong gói; cần xác nhận lại nếu lấy các quyết định khác làm baseline chính thức. Không âm thầm sửa các Collector.
- SUID/SGID review còn thiếu identity/hash đủ để gắn phê duyệt đúng đối tượng; code giữ null khi chưa đủ chứng cứ. 11 local-policy key chưa có hồ sơ ngoài host; không tự chuyển chúng thành approved/False. Các giới hạn aging rỗng, umask động, MTA binding nằm trong tài liệu 09/12.
- Chỉ có 8 key manual_review, trong đó hai projection có thể cần nhiều quyết định theo từng đối tượng. Không đồng nghĩa 8 câu hỏi cố định. Danh sách trích xuất không tự hoàn thiện chức năng Admin Review.
- Không đóng gói Normalization_V1_reference.zip hay bộ design sơ bộ 01–10 làm baseline thứ hai; chúng là giai đoạn trước. Không đóng gói lại các Collector cũ có interface khác. Các file nguồn riêng hoặc repository mới hơn trên máy người dùng chưa thể xác minh, một số tài liệu bản riêng không truy xuất được bytes. Bản đối chiếu tích hợp 09/12 là nguồn kỹ thuật mới nhất khôi phục được.

## Kiểm tra

Từ thư mục gói, chạy `python3 -m unittest discover -s tests -v` (Python 3.10+, GNU/Linux và các công cụ cần thiết; một số test yêu cầu môi trường OpenSSH). Bản log gốc 09/12 báo 237 đạt. Kiểm tra lại 10/12: 237 test được discovery/chạy, 231 đạt, 6 skipped theo điều kiện môi trường, 0 failure/error. Hai transcript được lưu nguyên. Tập key trong `v1/keys.py`, `snapshot_parameters_v1.csv`, `Evidence_Requirements_V1_Revised.csv` và `Evidence_Mapping_V1.csv` khớp nhau (116 key). Năm YAML trong hai archive gốc khớp từng byte. Không thực hiện audit live trên máy người dùng.

Ví dụ trên máy Linux kiểm thử có quyền cần thiết: `python3 audit_v1.py all --review > snapshot.json`. Không yêu cầu `--review` khi chỉ thu thập tự động. Không ghi dữ liệu thực của host vào gói.

`MANIFEST_SHA256.csv` liệt kê file và hash của bộ bàn giao này; `docs/Source_manifest.csv` là manifest nguồn gốc của bản 09/12.
