# Project Audit Linux Tool · Parser, Module Pipeline và Final Snapshot V1

**Bản đối chiếu và triển khai ngày 09/12/2026. Trạng thái tổng thể: PARTIAL IMPLEMENTATION.**

Cả 5 module đã có Parser và dùng chung luồng điều phối. 47 rule khai báo 116 evidence key khác nhau. Tập key trong mã khớp với cả 5 Rule YAML và Snapshot Parameters. Con số 116 đo độ phủ **tên trường**. Khả năng điền giá trị phụ thuộc vào nguồn thu, phạm vi quan sát và quyết định của người duyệt.

## 1. Phạm vi đã bàn giao

| Module ID | Rule | Key | Trạng thái | Có thể sử dụng ngay | Phần còn điều kiện |
|---|---:|---:|---|---|---|
| `ssh` | 14 | 18 | PARTIAL | 14 directive, danh sách access control, xác minh tệp banner, review đúng nội dung | Mapping đã có cho 18 key. Collector hiện tại chỉ đặt `LC_ALL=C` cho stat. Chuẩn locale chung còn thiếu. |
| `users` | 6 | 18 | PARTIAL | UID/GID local, defaults, aging theo account và review từng chính sách | Cột aging rỗng còn khác nghĩa giữa hai tài liệu. Collector chưa đặt locale chung. |
| `filesystem` | 15 | 39 | PARTIAL | Stat, phạm vi quét theo mount, world-writable, cây Include, mount chứa /tmp, umask tĩnh | Hash/identity cho hồ sơ SUID/SGID chưa được thu. Shell phụ thuộc luồng thực thi có thể làm umask chưa xác định. |
| `firewall` | 5 | 9 | COMPLETE theo phạm vi UFW V1 | UFW runtime, gói, systemd, IPv4 forwarding và policy lưu trên đĩa | Nguồn thiếu trả null. Kết quả này không đại diện cho toàn bộ kernel firewall. |
| `services` | 7 | 32 | PARTIAL | Gói, unit, listener, review từng endpoint, MTA trong phạm vi discovery | 11 trường cần policy ngoài host. Binding tượng trưng/default có thể cần dữ liệu cấu hình bổ sung. |

Gói kèm theo chứa mã, bản Collector đã đối chiếu, Registry dùng để kiểm tra, test và ma trận 116 dòng trong `docs/Evidence_Mapping_V1.csv`. Mỗi dòng ghi rule, key nguyên văn, command ID, kiểu, điều kiện đủ và trường hợp phải giữ null. Công việc dựa trên các tệp project đã lưu. Thư mục làm việc không có Git checkout, nên bản bàn giao là một gói chạy độc lập. Không có commit vào repo của bạn.

Theo ma trận chi tiết, **97 key đã có mapping**, **8 key có mapping một phần** và **11 key cần hồ sơ policy ngoài host**. Tám key một phần gồm bốn projection tuổi mật khẩu, hai field umask, một projection quyết định SUID/SGID và một projection địa chỉ bind MTA. Trường đã có mapping vẫn có thể nhận null khi lần thu thập cụ thể không đủ bằng chứng.

## 2. Nguồn và những chỗ cần phân xử

| Câu hỏi | Nguồn quyết định | Kết quả |
|---|---|---|
| Dữ liệu công khai gồm gì? | Master Implementation Prompt bạn gửi và Design 01–03 | Raw có `status/data/error`. Parser trả `data/diagnostics`. Snapshot chứa từng Module Pipeline Result có `status/data/error`. |
| Có những key và module ID nào? | 5 Rule Registry V1 Revised, Rule Schema V1, Snapshot Parameters YAML/CSV | Namespace là `ssh`, `users`, `filesystem`, `firewall`, `services`. Rule GRP thuộc `users`. YAML được nhóm theo file và không có thuộc tính `module_id` trên từng rule. Loader cần mang theo module của file. |
| Rule dùng kiểu nào? | `Design_Rule_Schema_V1.md` và `rule_schema_v1_revised.json` | `as`, format, enum, quantifier, conversion và security conditions thuộc Rule Engine. Mỗi projection giữ đủ số record và thứ tự. |
| Nguồn thực thi là gì? | 5 file `*_collector.py` hiện tại, `command_ids.py`, test Collector, đặc tả cuối từng module | Kết quả subprocess có stdout/stderr dạng bytes. Command có thể trả `None`. Các lỗi Collector hiện tại là danh sách chuỗi. |
| Có bản ghi thực tế không? | Bản capture Services từ Ubuntu Server ngày 08/12, báo cáo Filesystem và Services Collector | Đã phát lại 13 slot của capture Services. Cặp giá trị Nginx thu được là `enabled/active`, hai unit Apache đều được xác nhận `not-found`. |
| Các thiết kế cũ dùng để làm gì? | 10 file Design V1, hai PDF Architecture/Specification, mã Parser/Pipeline cũ, gói reference | Design 01–10 cho kiến trúc và bộ ca kiểm thử. CLI cũ dùng `ok`, một số parser nhận input hoặc schema khác. Gói mới có entry point riêng. |

**Bốn điểm ảnh hưởng trực tiếp đến mã.**

1. Registry định nghĩa `ssh.banner` là giá trị cấu hình và `ssh.banner_file.exists` là sự tồn tại của đối tượng tại đường dẫn. Design 04 dùng tên tạm `ssh.banner.exists` và coi một path là đã cấu hình. Hai quan sát này có thể khác nhau trên cùng máy. V1 giữ đường dẫn ở `ssh.banner`, rồi dùng kết quả stat cho key tồn tại. Bản SSH YAML có hậu tố `(1)` bắt đầu bằng dòng hỏng ` JSON.`. Bản cùng tên không hậu tố parse được, trùng dữ liệu với ZIP Revised và có cùng danh sách field như Snapshot Parameters.
2. Đặc tả Firewall Collector **Final Revised** và mã nguồn cùng chỉ định `ufw_status`, `packages`, `ufw_service`, `ip_forward`, `default_forward_policy`. Hai nguồn cuối cung cấp đúng dữ liệu cho FW-005. Phần iptables/nft trong Design 07 cũ không có raw source hoặc key tương ứng ở Registry này. Users dùng `useradd` làm nguồn thứ năm cho `INACTIVE`.
3. Hồ sơ Services Collector ghi rõ bốn quyết định MTA đã do AI đề xuất và được người dùng duyệt trước đó. Source thực hiện discovery qua gói, chọn binary Exim, điều phối phụ thuộc và tính status. Điều này xác nhận discovery trong phạm vi Postfix, Exim và Sendmail đã khai báo. Diễn giải alias, hostname, cấu hình mặc định và interface thực tế vẫn là bài toán riêng của Parser.
4. Hai nguồn mô tả khác nhau cho trường trống trong `/etc/shadow`. CSV Evidence Requirements nhắc mặc định −1/0. Snapshot Parameters yêu cầu giữ account và chẩn đoán trường rỗng. Bản này giữ slot `null` và tạm ngừng review của đúng chính sách đó. Các cột còn đầy đủ vẫn dùng được. Đối với directive mặc định lặp, Snapshot Parameters yêu cầu giữ mọi khai báo trong phạm vi. V1 giữ thứ tự và giá trị để Rule Engine còn có thể phát hiện mâu thuẫn.

## 3. Contract chạy một module

| Bước | Đầu vào | Đầu ra hoặc hành vi |
|---|---|---|
| Collector | Tùy chọn module | `{"status": ..., "data": {command_id: CompletedProcess hoặc None}, "error": [...]}`. Dữ liệu này chỉ tồn tại trong lúc xử lý. |
| Parser | Raw và danh sách `parser_errors` mới do Pipeline cấp | Khởi tạo toàn bộ key của module bằng `None`. Mỗi nhóm dựng dữ liệu, tmp và yêu cầu review trong biến cục bộ rồi commit cùng nhau. Trả `{"data": ..., "diagnostics": ...}`. |
| Manual Review | Danh sách `{evidence_key, temporary_key}` cùng nội dung cần duyệt | Hiển thị bản ghi đúng phạm vi, ghi `approved`, `rejected` hoặc giữ `null`. CLI chỉ hỏi khi chạy với `--review`. Callback có thể được truyền trực tiếp khi tích hợp. |
| Cleanup | Normalized data sau review | Chỉ lấy các key có trong hằng `KEYS[module]`. Kiểm tra kiểu public trước khi đưa vào snapshot. Token tạm, nội dung banner, command result và diagnostics kết thúc vòng đời tại đây. |
| Final Snapshot | Kết quả của từng Pipeline | `snapshot[module_id]` giữ đúng ba trường. Với full audit, một module gặp lỗi vẫn có block riêng và các module tiếp theo tiếp tục chạy. |
| Điểm nối Rule Engine | Module của rule | `rule_input(snapshot, module_id, report_errors)` trả bản sao dữ liệu được phép dùng. Engine thực hiện evidence check/conversion trên bản sao. |

**Cách lưu projection.** Tên logic được dùng nguyên văn làm key phẳng trong `data`. Ví dụ, để lấy UID cho rule USR-001, truy cập `snapshot["users"]["data"]["users.users[*].uid"]` cho UID của tài khoản; GID nhóm dùng `users.groups[*].gid`. Mảng `["0","1000","1000"]` giữ cả hai record có UID 1000. Các projection của cùng nguồn dùng cùng thứ tự dòng. Phần tham chiếu cũ `snapshot.facts` trong Rule Schema được gắn vào block module theo Master Prompt mới nhất. Mã Rule Engine khi đọc cần lookup nguyên key, không tách dấu chấm để tìm object lồng.

### Status và lỗi

| Trạng thái Collector | Parser bình thường | Parser có lỗi cục bộ, còn nhóm dùng được | Parser fatal |
|---|---|---|---|
| `success` | `success` | `partial` | `error` |
| `partial` | `partial` | `partial` | `error` |
| `error` | Skip Parser và Review, trả `error` | — | — |

Khi fatal hoặc Collector error, `data={}`. Hai danh sách `error.collector` và `error.parser` được giữ độc lập. Record Parser có `scope`, `exception`, `message` đã rút gọn. Khi mọi nhóm được thử đều hỏng cấu trúc và không nhóm nào commit, lỗi cuối được nâng thành fatal đúng một lần. Thiếu command, thiếu keyword và giá trị ngoài enum không tự làm phát sinh parser error. `None`, `False`, chuỗi rỗng, `"0"` và `[]` được phân biệt.

Nếu callback review gặp exception, Pipeline phát log vận hành, để quyết định đang xét ở `null` rồi cleanup. Lỗi này không xuất hiện lại trong snapshot. `KeyboardInterrupt` và `SystemExit` chuyển lên caller. Collector raise ngoài contract được ghi ở đúng nhóm collector. Lỗi finalize hoặc cleanup làm block đó trả `error` và được báo ở log. Engine đọc lỗi của `partial/error`, có thể sử dụng evidence đầy đủ của `partial` và bỏ qua evaluation với `error`.

**Ví dụ trên một máy có banner nhưng thiếu quyền stat.** Collector thu được `banner /etc/issue.net`; stat trả lỗi Permission denied. Pipeline trả `partial`, giữ `ssh.banner="/etc/issue.net"`, còn `ssh.banner_file.exists` và `ssh.banner_file.review_decision` đều bằng `null`. Nếu cùng lần chạy trả `maxauthtries 4`, evidence đó vẫn là chuỗi `"4"`. Lỗi quyền ở một tệp không quyết định được rule về số lần xác thực.

## 4. Thiết kế extraction theo module

### SSH

Tách mỗi directive hiệu lực tại khoảng trắng đầu tiên. 14 trường trực tiếp giữ chuỗi, gồm cả các số và giá trị ngoài ngưỡng. Với một scalar xuất hiện nhiều lần, các giá trị giống nhau cho cùng một quan sát; nếu khác nhau thì giữ null. Access control gom các dòng Allow/DenyUsers/Groups có đối số, giữ nguyên thứ tự, bản lặp và ngữ cảnh lệnh cho người duyệt. Thiếu output toàn bộ không đủ để tuyên bố access list rỗng.

| Quan sát | `ssh.banner_file.exists` | Review nội dung |
|---|---|---|
| Thiếu directive hoặc các path mâu thuẫn | null | null |
| `banner none` | false | rejected theo đặc tả SSH |
| Stat báo ENOENT rõ ràng bằng mẫu C đã xác minh | false | rejected |
| Stat thiếu, timeout, bị từ chối quyền hoặc thông báo không nhận diện | null | null |
| Stat thành công nhưng không phải regular file, hoặc cat lỗi | true | null |
| Stat regular file và cat hoàn tất, kể cả tệp rỗng | true | Gửi nguyên nội dung đến reviewer nếu có; không trim |

Source SSH đang dùng `%d %i %F` và xác minh FD. Parser nhận dạng cả dạng type-only đã mô tả trong Design 04. Khi path tương đối, cùng kết quả stat/cat của Collector quyết định việc đọc. Parser không mở lại đường dẫn.

### Users & Groups

`passwd` và `group` đã được awk rút thành `name:id`. Parser lấy cột thứ hai. `shadow` gồm `name:min:max:warn:inactive` của các account thỏa bộ lọc tại Collector. Một record thiếu cột làm rollback nhóm. Nhóm passwd hoặc group độc lập vẫn có thể commit. Mỗi review nhận các giá trị mặc định cùng các cặp tên account và giá trị tương ứng. Chỉ các projected value và quyết định công khai đi vào snapshot.

`login_defs` cấp PASS_MIN_DAYS, PASS_MAX_DAYS và PASS_WARN_AGE. `useradd -D` cấp INACTIVE. Đọc thành công mà không có khai báo cho phép ghi `configured=false`, `values=[]`. Khi truy vấn thất bại, cả hai field giữ null. Không dùng UID làm khóa dictionary để tránh mất bản ghi trùng.

### Filesystem

| Nhóm rule | Chứng cứ và điều kiện commit |
|---|---|
| FS-001, FS-008 | `scan_mounts` cấp phạm vi; tái dựng bộ lọc general rồi kiểm tra **từng** `find_*:<target>`. Đọc tên file bằng NUL để giữ tên chứa newline. Thiếu một target làm aggregate liên quan giữ null. Với thư mục world-writable, mỗi đường dẫn còn cần stat mode. |
| FS-002 đến FS-007 | Mỗi `stat:<path>` trả `%a %u %g %G`. Mode octal hợp lệ được đệm 4 chữ số, UID/GID giữ text. ENOENT cho `exists=false` và projection rỗng. Permission denied cho null. History cần kiểm tra cả opasswd và opasswd.old. |
| FS-009 | Bộ lọc SUID/SGID có phạm vi riêng. Scan hoàn tất và không có file cho `[]`. Có N file thì giữ N vị trí chưa có decision. Raw hiện chỉ cấp đường dẫn, chưa đủ gắn phê duyệt vào phiên bản file qua hash/identity. |
| FS-010, FS-011 | Lấy file chính và danh mục Include được Collector khám phá. Các key `include_lines:<path>` và thông tin leaf glob xác định tập file/thư mục. Thiếu kết quả hoặc có lỗi discovery làm tập tương ứng giữ null. Stat thành công cho file chính vẫn có thể xác nhận tồn tại. |
| FS-012 | Đọc đủ `/etc/profile`, `/etc/login.defs` và các script do `find_profile_scripts` phát hiện. Hỗ trợ số octal literal và phép gán symbolic shell đầy đủ cho u/g/o. Ví dụ `u=rwx,g=rx,o=` cho `0027`. Logic shell động, tương đối, source lồng hoặc tập file chưa đủ cho kết quả null. |
| FS-013 đến FS-015 | Dùng bảng `mount_options` độc lập. TARGET đúng `/tmp` cho `separate=true`. Khi chỉ thấy mount cha `/`, trả false và options của cha. Hai record ở cùng target mang options mâu thuẫn thì giữ null cho options. |

### Firewall

| Nguồn | Trường được điền |
|---|---|
| `ufw_status` | Tách `Status` và từng thành phần có nhãn incoming, outgoing, routed trong dòng `Default`. Giá trị `disabled` của routed được giữ nguyên. |
| `packages` | Inventory đầy đủ xác nhận gói ufw ở trạng thái installed hoặc vắng mặt. Với rc=1, chỉ một dòng dương tính hoàn chỉnh có thể chứng minh gói đã cài; record bị cắt không chứng minh vắng mặt. |
| `ufw_service` | Gắn UnitFileState và ActiveState theo đúng Id và LoadState. `not-found` không cho trạng thái runtime của một unit hiện hữu. |
| `ip_forward` | Ánh xạ giá trị kernel 0/1 thành false/true theo Snapshot Parameters. |
| `default_forward_policy` | Tách phép gán và dấu nháy. DROP → deny, ACCEPT → allow và REJECT → reject. Conflict, biểu thức chưa hiểu hoặc mất nguồn cho null. |

### Services

Package scope cụ thể là apache2, nginx, vsftpd, samba, họ tên gói telnetd và tftpd-hpa. Systemctl được ghép theo Id. Apache2 gồm cả socket và service. Một unit vắng mặt có xác minh có thể được loại khỏi tập unit hiện hữu. Thiếu toàn bộ một block bắt buộc làm cả projection chưa đủ. Một property thiếu chỉ làm projection phụ thuộc chưa đủ.

`ss_ipv4` và `ss_ipv6` phải cùng hoàn tất. Parser giữ protocol, địa chỉ, interface, port và process cho review từng endpoint. Projection SMTP lấy cổng 25/465/587 và bỏ port/brackets, biểu diễn wildcard đúng họ địa chỉ. Một review bị bỏ qua không làm biến mất endpoint tại vị trí đó.

MTA discovery căn cứ toàn bộ inventory dpkg hợp lệ. Trong phạm vi gói V1, không có MTA cho mảng bind rỗng. Khi có nhiều MTA, cần thu đủ tất cả nhánh. Parser nhận IP literal Postfix, Exim một literal hoặc danh sách với dấu tách chỉ định tường minh, và Sendmail có Addr tường minh trên mỗi directive. Với `all`, `loopback-only`, hostname, cấu hình default hoặc nhánh chưa đọc xong, aggregate giữ null khi raw chưa chứng minh tập địa chỉ thực tế. 5 trường quyền sử dụng dịch vụ và 6 quyết định chấp thuận giữ dependency cần hồ sơ ngoài host.

## 5. Design Decision Log

Quyền dùng một proposal trong V1 được ghi riêng với người đưa ra quyết định. “Đã đối chiếu” trong bảng chỉ các tệp nguồn bàn giao. Danh sách test sau đây dùng tên lớp hoặc phương thức trong `tests/test_normalization.py`.

| ID và chủ đề | Provenance | Authorization | Xác minh và quyết định | Giới hạn | Test · file |
|---|---|---|---|---|---|
| D01. Trách nhiệm và status | USER_DESIGNED | Contract V1 | Design 01–03 và source xác nhận hai nhóm lỗi, Collector partial vẫn parse, error thì skip. | Status mô tả xử lý dữ liệu. | `test_full_status_matrix` · pipeline.py |
| D02. Truyền lỗi và atomic group | AI_DELEGATED cho accumulator/helper; local/fatal gốc AI_PROPOSED + USER_APPROVED | AUTHORIZED_FOR_V1 | List mới cho mỗi lần gọi. Data, tmp, diagnostics cùng commit. Dùng chung context manager. | Không tái dùng dữ liệu sau fatal. | `test_atomic_rollback_includes_tmp_and_diagnostics` · common.py |
| D03. Error record, fatal | AI_PROPOSED | AUTHORIZED_FOR_V1 | Ghi scope, exception class, message tĩnh; promote một lần. Fatal trả data rỗng. | Log không chứa traceback/giá trị lỗi gốc. | `test_invalid_json_local_and_fatal_once` · common.py, pipeline.py |
| D04. Manual Review | Manual ở Pipeline gốc AI_PROPOSED + USER_APPROVED; shape diagnostics và xử lý exception AI_PROPOSED | AUTHORIZED_FOR_V1 | Review dùng cặp key/tmp. Dịch lựa chọn accepted sang enum Registry `approved`. Log operational khi exception. | Snapshot không lưu sự kiện review exception, danh tính hay biên bản phê duyệt. | `test_banner_decisions_and_cleanup`, `test_partial_cat_and_review_exception` · pipeline.py |
| D05. Cleanup và snapshot | AI_PROPOSED cho allowlist; cấu trúc module đã USER_APPROVED | AUTHORIZED_FOR_V1 | Parser và Pipeline dùng cùng bộ 116 key; snapshot có prefix nguyên vẹn. | Danh mục hiện tại chỉ cần scalar hoặc list. Boundary cũng bảo toàn dict/list lồng JSON-safe và chặn raw nội bộ. | `test_static_catalog_matches_all_registry_fields`, `test_json_cleanup_for_actual_nested_review_payloads` · keys.py, pipeline.py |
| D06. Xung đột và completeness | AI_DELEGATED ở Design 01; fallback AI_PROPOSED trong Design Review | AUTHORIZED_FOR_V1 | Khi hai quan sát về cùng một field mâu thuẫn, giữ null nếu thiếu precedence. Aggregate cần đủ scope. | Không suy negative từ nonzero. Riêng record dương tính ufw có đường xử lý ở FW03. | `test_rc1_positive_witness_no_negative_inference`, `test_scope_and_truncated_scans` · firewall.py, filesystem.py |
| D07. Module boundary | AI_PROPOSED | AUTHORIZED_FOR_V1 | Collector raise ghi vào collector. Cleanup raise phát log, module error và chạy tiếp. | Exception ngoài hai nguồn không có nhóm lưu riêng. | `test_snapshot_mixed_five_and_cli`, `test_cleanup_isolation` · pipeline.py |
| D08. SSH và phép chiếu | Key do nguồn project định nghĩa; tổ chức mapping AI_DELEGATED | AUTHORIZED_FOR_V1 | `banner_file.exists` đo stat. `[*]` giữ nguyên trong key phẳng, output projection là list. | Rule loader cần biết module trước khi lookup. | SSH, Users, Contract · ssh.py, keys.py |
| D09. MTA discovery | AI_PROPOSED + USER_APPROVED cho 4 quyết định ghi trong hồ sơ Collector | Quyết định cũ đã duyệt; parser subset AI_DELEGATED | Source và capture xác nhận gói, command IDs và cách skip. Chỉ giải binding đủ dữ liệu. | MTA ngoài danh sách và symbolic binding chưa có đủ chứng cứ. | `test_multi_mta_atomic_bindings` · services.py |
| D10. Filesystem discovery | AI_PROPOSED + USER_APPROVED cho 7 mục nêu ở báo cáo Collector; mapping Parser AI_DELEGATED | AUTHORIZED_FOR_V1 | Dùng hai bảng mount độc lập, bộ lọc có phạm vi riêng, raw dynamic ID đã kiểm tra. | Thiếu identity SUID và shell evaluation đầy đủ. | Filesystem, AdditionalCases · filesystem.py |
| D11. Cột aging rỗng | UNRESOLVED | Chỉ cho phép biểu diễn chưa xác định | Hai nguồn nêu cách xử lý khác nhau. Giữ vị trí account và giá trị null. | Chưa gán một mặc định nghiệp vụ. | `test_empty_aging_fields` · users.py |
| D12. Ranh giới engine | USER_DESIGNED; helper lấy bản sao là AI_DELEGATED | AUTHORIZED_FOR_V1 | Forward errors của partial/error, skip module error, copy data để conversion không mutate snapshot. | Bộ evaluator đầy đủ nằm ngoài phạm vi này. | `test_engine_reads_only_named_module_and_eligible_fields` · pipeline.py |

## 6. Kết quả xử lý B01–B10

| ID | Kết quả xác minh | Trạng thái thực tế |
|---|---|---|
| B01 · Registry | 47 rule và 116 key của năm YAML khớp Snapshot Parameters. Bản SSH có hậu tố bị hỏng được đối chiếu với ZIP. | VERIFIED trên bộ file project |
| B02 · Schema | Đã xác minh namespace, projection, kiểu tại evidence check, enum review, branch và conversion failure. | VERIFIED về contract. Đã kiểm thử điểm nối; evaluator chưa được triển khai ở đây. |
| B03 · Collector | Có đủ 5 source, command IDs, kiểu bytes, raw error và nguồn động Filesystem. | VERIFIED trên bộ file project |
| B04 · Locale | SSH chỉ truyền LC_ALL=C cho stat, không áp dụng đủ hai biến cho sshd/cat. Users không truyền env. Ba Collector còn lại truyền cả LC_ALL=C và LANGUAGE=C. | OPEN cho SSH/Users. Mã Collector bàn giao cùng gói giữ đúng bản đã test. |
| B05 · Review exception | Log vận hành, decision chưa có giữ null. Status tính từ Collector và Parser. | IMPLEMENTED; log không persist trong snapshot |
| B06 · Success + lỗi Collector | Cả năm source xây status success trên nhánh không có lỗi. Các test gốc cover các nhánh. Khi một caller ngoài contract vẫn cung cấp success kèm lỗi, Pipeline bảo toàn cả hai. | VERIFIED / TESTED |
| B07 · Orchestrator | Module boundary cô lập exception khi thu thập và finalize; lỗi finalize báo qua log. | IMPLEMENTED; chưa có kho lưu log riêng |
| B08 · MTA và Filesystem | Có đặc tả đã duyệt và code cho discovery, scope và dependency. Đã giải quyết các tên command và phạm vi có thể xác minh. | PARTIAL cho symbolic/default bindings, shell phức tạp và xác nhận identity SUID |
| B09 · Dữ liệu nhạy cảm | Nguồn shadow đã chiếu ở awk. Parser không lưu hash, raw stderr hay traceback. Lỗi Collector vẫn là chuỗi, che mẫu hash mật khẩu nhận diện được. | TESTED trong phạm vi nguồn hiện tại. Redaction không thay thế phân loại mọi bí mật tùy ý trong một đường dẫn do người dùng đặt. |
| B10 · Nonzero/partial | Mapping riêng cho ENOENT, dòng dpkg dương tính, đủ scope của từng aggregate. | IMPLEMENTED cho các nguồn có quy ước; trường thiếu chứng cứ giữ null |

## 7. Chạy và kiểm chứng

Từ thư mục đã giải nén, dùng Python 3.10+ trên GNU/Linux. Các test và CLI đã chạy bằng Python 3.12.16. Runtime Parser/Pipeline chỉ dùng standard library. Các Collector dùng những chương trình của hệ điều hành tương ứng.

```bash
python3 -m unittest discover -s tests -v
python3 audit_v1.py ssh --config /etc/ssh/sshd_config --review
python3 audit_v1.py all --timeout 30 > snapshot.json
```

CLI viết JSON ra stdout và đưa câu hỏi review ra stderr. Exit code 0 khi tất cả module được chọn success, 2 khi có partial, 1 khi có error. Với API, `snapshot()` chạy năm module; `run_module(...)` nhận một Collector và Parser cụ thể, phù hợp khi replay raw trong bộ test.

| Lần chạy | Kết quả | Điều đã xác minh |
|---|---|---|
| Hồi quy 5 Collector nguyên bản | 198 đạt, 0 lỗi, 0 bỏ qua | SSH 31, Users 22, Filesystem 82, Firewall 29, Services 34. |
| Toàn bộ suite | **237 đạt**, 0 failure, 0 error, 0 skip | Gồm 198 hồi quy và 39 test mới, trong đó có các test tham số hóa. Transcript ở `docs/test_results.txt`. |
| Replay Services Ubuntu Server | Thành công | Phát lại capture đã có trong project, kiểm tra đối tượng systemd theo Id, package Nginx và 2 unit Apache. |
| CLI thật `all --timeout 3` trên môi trường chạy | Exit 1, JSON có đủ 5 module | SSH error. Users, Filesystem, Firewall và Services partial. Không có parser error; Collector lần lượt có 1, 2, 11, 3, 6 lỗi. |
| Ubuntu triển khai thật với root, mọi backend hoạt động, review có hồ sơ bên ngoài | Chưa chạy | Chưa có bằng chứng end-to-end cho điều kiện này. |

Bộ 237 test cũng đã chạy lại thành công sau khi giải nén bản ZIP vào thư mục làm việc. Khi giải nén dưới `/tmp`, một test fixture Filesystem tự skip vì thư mục này thuộc tập loại trừ của general scan. Lần chạy bên ngoài `/tmp` có 0 skip.

### Thành phần trong gói

| Đường dẫn | Vai trò |
|---|---|
| `audit_v1.py` | Entry point full audit và single module, tùy chọn SSH, timeout, review. |
| `v1/keys.py`, `v1/common.py` | Key tĩnh, đọc command, atomic group, phân loại lỗi, parser dùng chung cho dpkg/systemd. |
| `v1/{ssh,users,filesystem,firewall,services}.py` | Extraction module-specific và tạo yêu cầu review tương ứng. |
| `v1/pipeline.py` | Review, cleanup, status, điều phối năm module và interface cho Rule Engine. |
| `*_collector.py`, `command_ids.py`, `tests/test_*_collector.py` | Bản sao nguồn và test Collector đã đối chiếu. |
| `registry/*.yaml` | Năm Registry hợp lệ để kiểm tra lại key. Runtime không load các file này. |
| `tests/test_normalization.py` | Test contract, hồi quy mapping, lỗi độc lập, review và snapshot. |
| `docs/` | Bản thiết kế này, ma trận evidence, transcript và manifest SHA-256 cho các nguồn đã dùng. |
