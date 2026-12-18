# Rule Schema Specification V1 Revised

Linux Security Configuration Assessment Tool — 14/11/2026

## 1. Phạm vi

Registry định nghĩa yêu cầu cần kiểm, evidence cần dùng, cách diễn giải dữ liệu và nguồn benchmark. Bộ này có **47 rule cho 47 recommendation**, tổ chức thành SSH, Users/Groups, Firewall, Filesystem và Services.

Cơ sở benchmark là PDF đã cung cấp: **CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0**, ngày 26/08/2026. Dùng tên/phiên bản trên cover, không suy phiên bản từ tên file. Lần chỉnh này gộp cấu trúc của bộ Expanded, không thêm control chưa nghiên cứu.

Field là hợp đồng đầu vào để thiết kế collector/normalizer sau. Chưa map JSON hiện tại, chưa sửa collector/parser và chưa triển khai Rule Engine. Hai JSON Schema chỉ xác thực định nghĩa rule/source.

Một recommendation → tối đa một rule, bỏ profiles và quy tắc xử lý kết quả là quyết định project, không phải yêu cầu CIS. Registry chưa chọn tập L1/L2 hoặc kết luận tuân thủ theo profile.

## 2. Cấu trúc rule

Mỗi file là một YAML document với root sequence không rỗng. Mỗi rule có đúng năm property bắt buộc:

| Property | Trách nhiệm / kiểu |
| --- | --- |
| `id` | String dạng `SSH-003`, duy nhất trong mọi file được load |
| `title` | String không rỗng; bản này dùng đúng tên recommendation trong source |
| `evidence_requirements` | Mapping evidence key → khai báo check độc lập |
| `security_conditions` | Root group `all` hoặc `any`, chứa cây điều kiện |
| `reference` | String trỏ đúng một Source ID |

Prefix ID đại diện nhóm chính, không ràng buộc namespace evidence. Rule Filesystem được phép dùng fact Users. Không thêm module, tags, severity, category, order hoặc depends_on.

Ví dụ SSH theo recommendation 5.1.18:

```yaml
- id: SSH-002
  title: Ensure sshd MaxAuthTries is configured
  evidence_requirements:
    ssh.maxauthtries:
      as: integer
  security_conditions:
    all:
      - field: ssh.maxauthtries
        operator: lte
        expected: 4
  reference: SRC-SSH-002
```

Giá trị `"6"` từ `sshd -T` vẫn là string trong dữ liệu SSH. `as: integer` tạo giá trị so sánh 6 trong evaluation view, nên condition FAIL. `"6s"` không thỏa hợp đồng integer: ERROR_EVIDENCE khi check cần dùng.

## 3. Evidence check theo nhánh

Một entry trong `evidence_requirements` là một check, nhận diện bằng evidence key. Leaf dùng chính `field` để lấy check. Field dùng cho cả `gte` và `lte` chỉ khai báo một lần.

Luồng dự kiến cho mỗi leaf cần xét:

1. Lấy check theo field; xác minh dữ liệu, nguồn và phạm vi có dùng được không.
2. Validate/cast theo declaration. Phần kiểm evidence tạo ERROR_EVIDENCE nếu lỗi.
3. Khi evidence hợp lệ, comparator chỉ trả PASS hoặc FAIL.
4. Bộ điều phối kết hợp nhánh theo bảng bên dưới. Không bắt buộc chuẩn bị evidence ở nhánh không cần để chứng minh kết quả.

Check có thể cache trong cùng lần đánh giá dữ liệu bất biến; không tự dùng lại review/evidence qua lần thu thập mới. Không thêm một cây AND/OR song song trong evidence section vì dễ lặp và lệch cây condition.

**any:** một nhánh PASS đủ để group PASS. Nếu chưa có PASS và còn nhánh lỗi evidence, trả ERROR_EVIDENCE. Chỉ FAIL khi mọi nhánh đều đánh giá được và FAIL. Không dừng toàn bộ OR chỉ vì nhánh đầu thiếu evidence.

**all:** dự thảo này yêu cầu mọi nhánh con có kết quả dùng được. Có ERROR_EVIDENCE thì group trả ERROR_EVIDENCE. Nếu không lỗi, ít nhất một FAIL thì FAIL; còn lại PASS. Đây là chính sách project tạm giữ từ gate cũ cho AND.

| A | B | `all(A, B)` | `any(A, B)` |
| --- | --- | --- | --- |
| PASS | PASS | PASS | PASS |
| PASS | FAIL | FAIL | PASS |
| PASS | ERROR_EVIDENCE | ERROR_EVIDENCE | PASS |
| FAIL | PASS | FAIL | PASS |
| FAIL | FAIL | FAIL | FAIL |
| FAIL | ERROR_EVIDENCE | ERROR_EVIDENCE | ERROR_EVIDENCE |
| ERROR_EVIDENCE | PASS | ERROR_EVIDENCE | PASS |
| ERROR_EVIDENCE | FAIL | ERROR_EVIDENCE | ERROR_EVIDENCE |
| ERROR_EVIDENCE | ERROR_EVIDENCE | ERROR_EVIDENCE | ERROR_EVIDENCE |

Với group lồng nhau, bảng áp dụng trên kết quả group con. `all(any(PASS, ERROR_EVIDENCE), PASS)` vẫn PASS vì group any đã có nhánh chứng minh được kết quả. Thứ tự YAML không được làm đổi verdict.

Ví dụ FW-005: `default_routed_policy == deny` đã được xác minh thì OR PASS, không cần forwarding/persistent evidence chỉ để kiểm nhánh khác. Nếu policy là disabled, nhánh AND cần đủ forwarding và persistent evidence.

“Check A thành công” chỉ nói dữ liệu A hợp lệ. Nếu condition A FAIL thì OR vẫn cần B. Không coi evidence hợp lệ là security PASS.

## 4. Grammar condition

| Node | Dạng hợp lệ | Giới hạn |
| --- | --- | --- |
| AND group | `all: [node, ...]` | Đúng một key, sequence không rỗng |
| OR group | `any: [node, ...]` | Đúng một key, sequence không rỗng |
| Leaf | `field`, `operator`, `expected` | Chỉ thêm `quantifier: all` cho phép scalar trên projection |

Root phải là group. Không trộn all/any cùng một node, hoặc group với leaf. Nested group phục vụ AND kết hợp OR như SVC-001. Không có expression string, shell, Python, eval, regex tùy ý hoặc NOT.

Ví dụ không hợp lệ:

```yaml
security_conditions:
  all: []                 # Group rỗng.
  any:                    # Không được có cả all và any.
    - field: ssh.maxauthtries
      operator: lte
      expected: "4"       # Expected số phải là integer, không phải string.
```

## 5. Field và collection

Field là evidence key logic, tương đối từ `snapshot.facts` khi thiết kế snapshot sau; không có prefix đó trong YAML. Namespace: ssh, users, filesystem, firewall, services. Segment là identifier chữ thường/underscore, có thể thêm chữ số sau ký tự đầu; dấu chấm phân tách segment.

| Ví dụ | Hợp lệ? | Diễn giải |
| --- | --- | --- |
| `ssh.permitrootlogin` | Có | Scalar effective directive |
| `users.users[*].uid` | Có | Projection của toàn bộ local users trong scope |
| `filesystem.files.passwd.existing[*].mode` | Có | Logical role passwd, không dùng pathname literal |
| `filesystem./etc/passwd.mode` | Không | Tên file literal trong path |
| `users.users[0].uid` | Không | Phụ thuộc vị trí phần tử |
| `users.users[*].groups[*].gid` | Không | Nested collection chưa được định nghĩa |

Tối đa một wildcard. Nhiều wildcard không tự gây xung đột; giới hạn này tránh đưa ngữ nghĩa nested collection chưa thiết kế vào V1.

Không dùng YAML selector để chọn UID=0 hoặc account có password. Provider cung cấp tập quan sát có scope rõ, như `users.password_enabled_local_accounts`, theo đối tượng trong audit. Không được lọc bỏ record lỗi hoặc không đạt để tạo PASS.

Hai predicate trên hai projection không biểu diễn được yêu cầu “cùng một account thỏa A OR B”. Bộ hiện tại chưa cần tương quan đó. Khi có requirement thực, phải thiết kế chọn record hoặc quantifier theo object riêng; chưa thêm filter/join/index tùy ý.

## 6. Evidence declaration

| Property | Quy định |
| --- | --- |
| `as` | Bắt buộc: string, integer, boolean, array |
| `format` | Tùy chọn cho string; V1 có octal_mode, ip_address |
| `enum` | Sequence scalar không rỗng, không trùng, đúng kiểu as; không dùng cho whole array |
| `items` | Kiểu scalar của direct array: string/integer/boolean; bắt buộc cho contains |

Với path có wildcard, as mô tả từng giá trị scalar được chiếu. Không dùng as array/items cho projection.

| as | Giá trị được chấp nhận khi check |
| --- | --- |
| string | String nguyên bản; không tự trim, đổi case hoặc string hóa kiểu khác |
| integer | Integer loại trừ boolean; hoặc string ASCII khớp `-?[0-9]+`, cast base 10 trong evaluation view |
| boolean | Boolean có ngữ nghĩa rõ từ nguồn; không cast string yes/no/true/false ngầm |
| array | Array thực; không cast missing/null/command error thành [] |

octal_mode yêu cầu string gồm chữ số 0–7, giá trị không vượt 07777, parse base 8. Expected mask phải quote, ví dụ `'0644'`. ip_address yêu cầu IPv4/IPv6 hợp lệ, đã tách port/brackets; symbolic binding phải được provider giải nghĩa có căn cứ.

enum kiểm dữ liệu hợp lệ, không thay security condition: approved và rejected đều hợp lệ; condition expected approved mới phân biệt PASS/FAIL. pending hoặc review thiếu là ERROR_EVIDENCE khi cần dùng. Service ActiveState trong bộ này nhận active/inactive/failed; trạng thái chuyển tiếp chưa dùng để kết luận. UnitFileState bad hoặc chưa biết không được coi disabled chỉ vì khác enabled.

Giữ nguyên directive/string từ sshd -T. Kết quả command là effective configuration theo ngữ cảnh, không phải nội dung nguyên văn file, không chứng minh daemon đã reload và có thể phụ thuộc -C/Match. Provider cần xác định đúng ngữ cảnh audit.

## 7. Operator contracts

Scalar là string/integer/boolean; expected không cast ngầm. Phép scalar trên projection bắt buộc `quantifier: all`; phép aggregate không có quantifier.

| Operator | Evidence / expected | Ngữ nghĩa |
| --- | --- | --- |
| eq, ne | Scalar / scalar cùng kiểu | Bằng/khác chính xác, không whole-array equality |
| gt, gte, lte | Integer / integer | So sánh số, không nhận boolean |
| in | Scalar / list không rỗng, không trùng, cùng kiểu | Thuộc expected list |
| unique | Projected scalar array / boolean | Duplicate trên toàn tập; không quantifier |
| is_empty | Direct string hoặc array / boolean | Predicate rỗng; không nhận projection |
| contains | Direct array có items / scalar đúng kiểu items | Chứa token chính xác, không substring |
| mode_subset_of | String octal_mode / octal string | `(actual & ~allowed) == 0` |
| bits_all_set | String octal_mode / octal string | `(actual & required) == required` |
| is_absolute_path | String / boolean | POSIX absolute path, bắt đầu bằng /; không đọc filesystem |
| is_loopback | String ip_address / boolean | IP loopback; IPv4-mapped IPv6 xét địa chỉ được ánh xạ |

Predicate so sánh kết quả của nó với expected boolean. Expected của eq/ne/in phải nằm trong enum nếu có khai báo. Ví dụ unique expected false yêu cầu có duplicate; is_empty expected false yêu cầu không rỗng.

Projection không được bỏ record thiếu field, đổi thứ tự, loại duplicate hoặc bỏ invalid value. Một phần tử invalid làm check của field đó không dùng được dù phần tử khác đã đủ tạo FAIL.

quantifier all trên tập rỗng đã xác minh là PASS theo logic phổ quát; unique trên tập rỗng cũng đúng. Điều đó không chứng minh một đối tượng bắt buộc tồn tại. File bắt buộc có check exists riêng; file optional có thể dùng existing inventory rỗng. Discovery lỗi không phải tập rỗng hợp lệ.

Không dùng lte/gte để kiểm quyền: 0604 nhỏ hơn 0640 về số nhưng vẫn cho others đọc; umask 0040 lớn hơn 0027 nhưng thiếu bit cần. Hai operator bit phục vụ permission, sticky bit và umask.

## 8. Lỗi evidence và lỗi định nghĩa

| Trường hợp | Kết quả / phân loại |
| --- | --- |
| Thiếu property rule, sai operator/expected, duplicate ID/key, reference không có | Lỗi định nghĩa, từ chối load; không là verdict host |
| Field cần dùng missing/null, cast/format/enum sai | ERROR_EVIDENCE |
| Collection lỗi, scope không đầy đủ, permission denied, review chưa xong | ERROR_EVIDENCE khi nhánh cần dùng |
| Required file đã xác minh ENOENT | exists false và existing []; condition FAIL nếu evidence khác cần dùng hợp lệ |
| Package absent sau discovery đầy đủ | Inventory [] hợp lệ, có thể chứng minh nhánh package absent PASS |
| Optional opasswd absent | Existing observations rỗng sau khi xét đủ opasswd và opasswd.old |
| Review rejected đúng đối tượng và còn hiệu lực | Evidence hợp lệ; điều kiện yêu cầu approved FAIL |

Type đúng chưa đủ: exists=true phải khớp observation đúng đối tượng; review phải bao phủ inventory hiện tại; [] cần discovery đủ scope. Cách mang provenance/completeness, command error và error class thuộc thiết kế collector/normalizer/engine sau. Không thêm class/error/result property vào rule.

Với shadow aging, provider phải diễn giải field trống, không bỏ account. Thiết kế giữ max/inactive không giới hạn thành sentinel -1; min/warn không đặt giới hạn/cảnh báo thành 0. Không thu hash password chỉ để kiểm aging. Inventory local passwd/group không tự đồng nhất với mọi kết quả NSS từ getent.

## 9. Source Registry

Source Registry là mapping Source ID → đúng bốn property:

```yaml
SRC-SSH-002:
  document: CIS Ubuntu Linux 26.04 LTS Benchmark
  version: 1.0.0
  recommendation: 5.1.18
  title: Ensure sshd MaxAuthTries is configured
```

version và recommendation là string. reference phải tồn tại. Giữ Source ID khi recommendation không thay đổi. Identity recommendation là tuple **(document, version, recommendation)**, không chỉ số 5.1.18.

Hai Source ID không được cùng identity, hai rule không được cùng recommendation. Không được lách quan hệ một recommendation/một rule bằng Source ID khác. Bản này có 47 source đều được dùng; registry nói chung có thể chuẩn bị source chưa dùng, nhưng không tạo nội dung benchmark chưa xác minh.

Rule title dùng recommendation đầy đủ. Rule gộp giữ ID canonical cũ và đủ condition trong cùng cây, không có rule phụ hoặc depends_on.

## 10. Scope và evidence theo module

| Module | Rule | Evidence cần xây / điều kiện áp dụng |
| --- | ---: | --- |
| SSH | 14 | Effective directives đúng ngữ cảnh, access policy và banner review |
| Users/Groups | 6 | Complete local UID/GID, defaults và password-enabled accounts, policy review |
| Firewall | 5 | UFW package/unit/status, incoming/outgoing/routed, forwarding/persistent branch |
| Filesystem | 15 | File roles, stat owner/group/mode, complete discovery, mount, umask, SUID/SGID review |
| Services | 7 | Scoped packages/units, explicit role/dependency approval, endpoint review, MTA addresses |

Giữ các quyết định đã đối chiếu từ Expanded: inactive lock tối đa 45 ngày; không hardcode shadow GID 42; SUID/SGID không bắt inventory rỗng; tmp flag checks có nhánh mount riêng; umask là systemwide default, không phải process hiện tại. Apache và NGINX đều nằm trong SVC-001.

Policy/review là evidence ngoại sinh, không suy approval từ installed package hoặc port mở. web_server_authorized=true chỉ là applicability của control dịch vụ không cần thiết, không chứng minh web server đã harden. Không thêm blanket role exception cho Telnet ngoài source. SUID/SGID review gắn file identity; listening review gắn process/service, address/interface, port và protocol.

Source 5.4.1.2, 7.1.13, 2.1.23 có audit method Manual trong tài liệu. Registry kiểm được quyết định review đã có, không biến toàn bộ audit thành discovery tự động. Method được giữ trong migration CSV, ngoài source YAML.

Evidence_Requirements_V1_Revised.csv có 116 key, nguồn cần thu, kiểu, scope và rule dùng. Tất cả đánh dấu **NEEDS_EVIDENCE** trong nghiên cứu đầu vào vì chưa map/verify output collector ở lần chỉnh này; không khẳng định mọi host đều thiếu evidence.

## 11. Validation

1. Parse một YAML document an toàn; reject duplicate/non-string key, merge, anchor, alias, custom tag.
2. JSON Schema: shape, required/extra property, grammar path/group/leaf và expected type cơ bản.
3. Semantic validation: global ID, reference, identity source, một recommendation/một rule, tương thích operator/as/format/items/enum.
4. Field trong condition phải có declaration, declaration phải được dùng. Quy tắc này không buộc mọi declaration chạy ở runtime.
5. Đối chiếu source với PDF và bảo toàn predicate khi gộp. JSON Schema không tự xác minh benchmark.

Validation_Cases_V1_Revised.csv phân biệt test đã chạy và runtime case chỉ thiết kế. Test đã chạy kiểm định nghĩa, bảng logic abstract và phép bit/IP, không đánh giá YAML trên host. Số lượng/kết quả trong README.

Hai JSON Schema không thay semantic validator hoặc evidence completeness check.

## 12. Giới hạn và bước tiếp theo

- Chưa hỗ trợ correlated object selection, nested array, join, NOT hoặc expression tùy ý.
- Chưa chọn profile L1/L2; không gắn kết luận profile cho tập rule này.
- Provenance/completeness/review binding và error class cần chốt cùng collection/normalization/engine.
- `all(FAIL, ERROR_EVIDENCE) = ERROR_EVIDENCE` là quyết định dự thảo cần review, không phải yêu cầu CIS.
- Gộp rule tránh PASS subcheck đại diện toàn recommendation; độ bao phủ vẫn phụ thuộc scope/evidence contract, không suy từ việc YAML hợp lệ rằng host đã tuân thủ.

Giữ các điểm audit cần review khi triển khai từ PDF: 2.1.22 có regex liệt kê 0.0.0.0 dù requirement local-only; rule dùng loopback thực, wildcard không là loopback. 5.4.3.3 dùng bit semantics thay regex minh họa không bao phủ mọi biểu diễn umask. Quyết định required existence của gshadow cần xác nhận cho môi trường vì tài liệu ghi chú file có thể không hiện hữu mặc định.

Thứ tự tiếp theo: review semantics và input contract → thiết kế collector theo evidence CSV → normalization có provenance/completeness → Rule Engine theo runtime test cases. Không refactor collection hoặc tạo output snapshot trong gói này.
