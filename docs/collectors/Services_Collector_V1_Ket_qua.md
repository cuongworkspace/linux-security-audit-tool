# Services Collector V1

**Kết quả ngày 08/12/2026** · 34/34 test Services và 82/82 test hồi quy đạt. Lượt chạy cuối có 0 test thất bại, 0 test bỏ qua. Tổng số gồm 29 test theo đặc tả, 2 test bổ sung về điều phối, 2 test Sendmail dùng fixture và 1 test trên máy Debian.

## Các hàm

| Hàm | Trách nhiệm |
|---|---|
| `collect_services(*, timeout=30)` | Khởi tạo 13 key với giá trị `None`, chạy chín lệnh độc lập, gọi nhánh MTA và xác định status từ kết quả thu thập. |
| `_collect_mta(data, errors, timeout)` | Kiểm tra toàn bộ các dòng inventory trước khi chạy lệnh của từng MTA có gói ở trạng thái `installed`. Chọn một executable cho Exim. |
| `_run(command_id, args, errors, timeout)` | Thực thi một lệnh với timeout riêng, `LC_ALL=C`, `LANGUAGE=C`. Giữ nguyên `CompletedProcess` và ghi một lỗi cho lần thực thi thất bại. |

## Mapping nguồn thu thập với rule

| Nguồn trong `data` | Lệnh hoặc đối tượng được truy vấn | Rule |
|---|---|---|
| `packages` | Một lần `dpkg-query -W` cho toàn bộ inventory | SVC-001, 004, 005, 006, 007. SVC-008 dùng để phát hiện MTA. |
| `apache2`, `nginx` | Hai lần `systemctl show`. Apache2 lấy cả socket và service trong một lệnh. | SVC-001 |
| `vsftpd` | `systemctl show` cho `vsftpd.service` | SVC-004 |
| `samba` | `systemctl show` cho `smbd.service` | SVC-005 |
| `telnet` | `systemctl show` cho `inetutils-inetd.service` | SVC-006 |
| `tftpd_hpa` | `systemctl show` cho `tftpd-hpa.service` | SVC-007 |
| `ss_ipv4`, `ss_ipv6` | `ss -4 -H -lntup` và `ss -6 -H -lntup`, mỗi họ địa chỉ một lần | SVC-003, SVC-008 |
| `postfix` | `postconf -h inet_interfaces` | SVC-008 |
| `exim4`, `exim` | Một executable đã chọn với `-bP local_interfaces` | SVC-008 |
| `sendmail` | `awk` đọc các chỉ thị `O DaemonPortOptions` trong `/etc/mail/sendmail.cf` | SVC-008 |

## Kết quả 29 ca bắt buộc

Các ca S01–S29 dùng mock để kiểm tra lệnh được gọi hoặc được bỏ qua, thứ tự, timeout, lựa chọn executable, locale, nguyên vẹn của raw data, status và nguồn lỗi.

| Ca | Tình huống | Status quan sát khớp kỳ vọng | Kết quả |
|---|---|---|---|
| S01 | Không có MTA | `success` | Đạt |
| S02 | Chỉ có Postfix | `success` | Đạt |
| S03 | Chỉ có Exim4 | `success` | Đạt |
| S04 | Exim dùng executable exim | `success` | Đạt |
| S05 | Cả exim4 và exim đều có | `success` | Đạt |
| S06 | Chỉ có Sendmail | `success` | Đạt |
| S07 | Nhiều MTA cùng được phát hiện | `success` | Đạt |
| S08 | Package MTA chỉ ở trạng thái config-files | `success` | Đạt |
| S09 | dpkg-query nonzero | `partial` | Đạt |
| S10 | dpkg-query timeout | `partial` | Đạt |
| S11 | Package inventory sai cấu trúc | `partial` | Đạt |
| S12 | Exim đã cài nhưng thiếu cả hai executable | `partial` | Đạt |
| S13 | postconf nonzero | `partial` | Đạt |
| S14 | Exim đã chọn thực thi thất bại, không fallback | `partial` | Đạt |
| S15 | Sendmail awk không tìm thấy dòng, trả 0 | `success` | Đạt |
| S16 | Sendmail configuration không đọc được | `partial` | Đạt |
| S17 | Một systemctl thất bại | `partial` | Đạt |
| S18 | Unit not-found, returncode 0 | `success` | Đạt |
| S19 | Unit not-found, returncode nonzero | `partial` | Đạt |
| S20 | ss IPv4 thất bại | `partial` | Đạt |
| S21 | ss IPv6 thất bại | `partial` | Đạt |
| S22 | ss stdout rỗng, returncode 0 | `success` | Đạt |
| S23 | Tất cả command trả nonzero | `error` | Đạt |
| S24 | Tất cả command phát sinh exception | `error` | Đạt |
| S25 | Chỉ một command thành công | `partial` | Đạt |
| S26 | Command nonzero nhưng có stdout | `partial` | Đạt |
| S27 | Returncode 0 nhưng stderr có nội dung | `success` | Đạt |
| S28 | Service active hoặc enabled, thu thập thành công | `success` | Đạt |
| S29 | Môi trường ban đầu LANGUAGE khác C | `success` | Đạt |

## Kiểm tra bổ sung

| Kiểm tra | Cách chạy và kết quả |
|---|---|
| Inventory rỗng hợp lệ | Mock · `dpkg-query` trả 0 và `stdout=b""`. Collector bỏ qua MTA, status `success`. |
| Nhiều lỗi trong các nhánh MTA | Mock · Postfix trả lỗi, Exim thiếu cả hai executable, Sendmail vẫn chạy. Hai lỗi được ghi, status `partial`. |
| Sendmail có directive | Fixture · `dpkg-query` thật đọc database tạm có `sendmail-bin`. `awk` thật đọc file tạm, giữ đúng chữ thường, khoảng trắng, comment cuối dòng và khai báo lặp. Dòng comment toàn dòng và tên directive chỉ trùng tiền tố bị loại. Các nguồn systemd/socket được mô phỏng trong fixture. |
| Sendmail thiếu directive | Fixture · Cùng thiết lập, `awk` trả 0 và stdout rỗng. Collector trả `success`. |
| Smoke test trên host | Toàn bộ lệnh được gọi qua `collect_services()` với đường dẫn và môi trường thực tế. Chi tiết bên dưới. |
| Hồi quy | SSH 31/31, Users & Groups 22/22, Firewall 29/29. |

## Lần chạy trên host

Môi trường Debian 13, UID 1000. PID 1 là `codex`. Kết quả dưới đây ghi nhận mã trả về và kích thước stdout. Đầu ra thô minh họa có thể sao chép ở mục tiếp theo.

| Nguồn | Kết quả | Số byte stdout |
|---|---|---:|
| `packages` | returncode 0 | 0 |
| `apache2` | returncode 1 | 0 |
| `nginx` | returncode 1 | 0 |
| `vsftpd` | returncode 1 | 0 |
| `samba` | returncode 1 | 0 |
| `telnet` | returncode 1 | 0 |
| `tftpd_hpa` | returncode 1 | 0 |
| `ss_ipv4` | returncode 0 | 102 |
| `ss_ipv6` | returncode 0 | 0 |
| `postfix` | Bỏ qua theo inventory | — |
| `exim4` | Bỏ qua theo inventory | — |
| `exim` | Bỏ qua theo inventory | — |
| `sendmail` | Bỏ qua theo inventory | — |

Status `partial`, 6 lỗi. Sáu lệnh `systemctl` báo systemd không chạy ở PID 1. Cả hai lệnh `ss` trả 0 và ghi `Cannot open netlink socket: Operation not permitted` vào stderr. Vì vậy lượt chạy này chưa xác minh tính đầy đủ của danh sách socket thực tế.

## Ba mẫu raw output

Các mẫu bên dưới được tạo bằng cách gọi Collector với dữ liệu mô phỏng như S02, S11 và S24. Mỗi giá trị `CompletedProcess(...)` là biểu diễn Python của chính đối tượng Collector trả về. Có thể dùng `from subprocess import CompletedProcess` để đọc lại các biểu thức này.

### S02 · Postfix đã cài

```python
{
    "status": 'success',
    "data": {
        'packages': CompletedProcess(args=['dpkg-query', '-W', '-f=${Package}\\t${db:Status-Status}\\n'], returncode=0, stdout=b'postfix\tinstalled\n', stderr=b''),
        'apache2': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'apache2.socket', 'apache2.service'], returncode=0, stdout=b'', stderr=b''),
        'nginx': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'nginx.service'], returncode=0, stdout=b'', stderr=b''),
        'vsftpd': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'vsftpd.service'], returncode=0, stdout=b'', stderr=b''),
        'samba': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'smbd.service'], returncode=0, stdout=b'', stderr=b''),
        'telnet': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'inetutils-inetd.service'], returncode=0, stdout=b'', stderr=b''),
        'tftpd_hpa': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'tftpd-hpa.service'], returncode=0, stdout=b'', stderr=b''),
        'ss_ipv4': CompletedProcess(args=['ss', '-4', '-H', '-lntup'], returncode=0, stdout=b'', stderr=b''),
        'ss_ipv6': CompletedProcess(args=['ss', '-6', '-H', '-lntup'], returncode=0, stdout=b'', stderr=b''),
        'postfix': CompletedProcess(args=['postconf', '-h', 'inet_interfaces'], returncode=0, stdout=b'loopback-only\n', stderr=b''),
        'exim4': None,
        'exim': None,
        'sendmail': None,
    },
    "error": [
    ],
}
```

### S11 · Inventory sai ở dòng 2

```python
{
    "status": 'partial',
    "data": {
        'packages': CompletedProcess(args=['dpkg-query', '-W', '-f=${Package}\\t${db:Status-Status}\\n'], returncode=0, stdout=b'postfix\tinstalled\nbad-row\nsendmail-bin\tinstalled\n', stderr=b''),
        'apache2': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'apache2.socket', 'apache2.service'], returncode=0, stdout=b'', stderr=b''),
        'nginx': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'nginx.service'], returncode=0, stdout=b'', stderr=b''),
        'vsftpd': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'vsftpd.service'], returncode=0, stdout=b'', stderr=b''),
        'samba': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'smbd.service'], returncode=0, stdout=b'', stderr=b''),
        'telnet': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'inetutils-inetd.service'], returncode=0, stdout=b'', stderr=b''),
        'tftpd_hpa': CompletedProcess(args=['systemctl', 'show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'UnitFileState', '-p', 'ActiveState', 'tftpd-hpa.service'], returncode=0, stdout=b'', stderr=b''),
        'ss_ipv4': CompletedProcess(args=['ss', '-4', '-H', '-lntup'], returncode=0, stdout=b'', stderr=b''),
        'ss_ipv6': CompletedProcess(args=['ss', '-6', '-H', '-lntup'], returncode=0, stdout=b'', stderr=b''),
        'postfix': None,
        'exim4': None,
        'exim': None,
        'sendmail': None,
    },
    "error": [
        'packages: invalid dpkg inventory row 2',
    ],
}
```

### S24 · Cả chín lệnh bắt buộc phát sinh exception

```python
{
    "status": 'error',
    "data": {
        'packages': None,
        'apache2': None,
        'nginx': None,
        'vsftpd': None,
        'samba': None,
        'telnet': None,
        'tftpd_hpa': None,
        'ss_ipv4': None,
        'ss_ipv6': None,
        'postfix': None,
        'exim4': None,
        'exim': None,
        'sendmail': None,
    },
    "error": [
        'packages: [Errno 2] dpkg-query',
        'apache2: [Errno 2] systemctl',
        'nginx: [Errno 2] systemctl',
        'vsftpd: [Errno 2] systemctl',
        'samba: [Errno 2] systemctl',
        'telnet: [Errno 2] systemctl',
        'tftpd_hpa: [Errno 2] systemctl',
        'ss_ipv4: [Errno 2] ss',
        'ss_ipv6: [Errno 2] ss',
    ],
}
```

## Nguồn thiết kế và giới hạn

- **AI_PROPOSED_APPROVED** — Bốn quyết định do AI đề xuất và người dùng đã duyệt gồm phát hiện MTA qua gói `installed`, ưu tiên `exim4` rồi `exim`, sự phụ thuộc của lệnh MTA vào inventory hợp lệ và cách xác định status từ kết quả thực thi cùng lỗi điều phối.
- Trong V1, discovery nhận diện `postfix`, `exim4-daemon-light`, `exim4-daemon-heavy` và `sendmail-bin`. MTA cài thủ công hoặc qua gói khác nằm ngoài phạm vi phát hiện.
- Quy ước triển khai cho inventory: stdout rỗng khi mã trả về bằng 0 biểu thị 0 bản ghi. Một dòng hiện diện phải có tên gói đúng cú pháp, một tab và trạng thái dpkg hợp lệ. Chỉ một dòng sai cũng khiến Collector bỏ toàn bộ nhánh MTA và ghi một lỗi tại `packages`. Dữ liệu thô ban đầu vẫn có trong kết quả.
- Các command chạy tuần tự. Timeout được tính riêng cho mỗi command. Kết quả phản ánh từng thời điểm thu thập.
- Chưa kiểm thử end-to-end với quyền root trên máy có systemd hoạt động cùng Postfix, Exim hoặc Sendmail thực sự được cài đặt. Nhánh Postfix và lựa chọn Exim được kiểm tra bằng mock. Nhánh Sendmail được kiểm tra thêm bằng binary `dpkg-query` và `awk` thật trên fixture tạm.
