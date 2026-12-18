# Filesystem Collector V1 — Kết quả triển khai và kiểm thử

**Ngày 08/12/2026 · 82/82 test Filesystem đạt · 116/116 test hồi quy đạt.** Trong 82 test Filesystem có 70 ca bắt buộc, 5 ca mock bổ sung và 7 ca dùng công cụ thật. Tổng số tính theo phương thức unittest. Các bộ tham số trong cùng một phương thức được tính là một test. Lượt chạy cuối có 0 lỗi, 0 thất bại và 0 ca bỏ qua.

## Phạm vi đã triển khai

Điểm gọi là `collect_filesystem(*, timeout=30)`. Mỗi lần gọi trả về một dict với đúng ba khóa `status`, `data` và `error`. `data` là dict ánh xạ command ID sang chính `subprocess.CompletedProcess` do `subprocess.run` trả về, hoặc `None`. `error` là danh sách chuỗi mang ID hoặc bước lỗi và target liên quan. Toàn bộ stdout/stderr giữ ở dạng bytes, kể cả dấu NUL, dữ liệu không phải UTF-8 và stdout của lệnh kết thúc khác 0.

| Thành phần | Trách nhiệm |
|---|---|
| `collect_filesystem` | Thu thập các nhóm độc lập, sau đó tính status từ kết quả và lỗi điều phối. |
| `_run` | Chạy argv dạng list với timeout mỗi lệnh, `capture_output=True`, `check=False`, `LC_ALL=C` và `LANGUAGE=C`. Giữ kết quả nonzero. Khi gặp `TimeoutExpired` hoặc `OSError`, ghi một lỗi và trả `None`. |
| `_Collection` | Giữ dữ liệu và lần thực thi trong một lượt gọi. `run` dành key trước khi chạy và tái sử dụng kết quả trùng, kể cả khi lệnh phát sinh exception. `metadata` chạy stat quyền và chủ sở hữu. `paths` chỉ giao danh sách đường dẫn cho bước sau khi tìm kiếm thành công và dữ liệu NUL hợp lệ. `read` xác minh descriptor trước khi đưa vào stdin của awk/cat, rồi đóng descriptor. |
| `_scan_mounts`, `_scan_general` | Kiểm tra inventory, chọn mount riêng cho từng nhóm, chạy find và lấy stat của directory world-writable. |
| `_ssh_configs` | Duyệt hàng đợi từ file chính và các file mặc định, lưu evidence riêng cho từng đường dẫn và chặn việc mở rộng lặp. |
| `_include_patterns`, `_resolve_include` | Tách đối số Include thuộc cú pháp hỗ trợ và tìm từng thành phần qua GNU find. Mỗi bước glob có raw result riêng. |

Nguồn đối chiếu của bản này gồm `filesystem_rule_v1.yaml`, các dòng Filesystem của `snapshot_parameters_v1.csv`, contract của các Collector hiện có và đặc tả triển khai đính kèm. Tệp bàn giao gồm Collector, định danh dùng chung, bộ test và báo cáo này.

## Mapping command và Rule ID

| Rule | Command ID | Nguồn raw và phạm vi |
|---|---|---|
| FS-001 | `scan_mounts`, `find_nouser:<mount>`, `find_nogroup:<mount>` | Inventory B1 và hai lần find độc lập cho từng general mount. |
| FS-002 | `stat:/etc/passwd` | Mode, UID, GID và tên group. |
| FS-003 | `stat:/etc/group` | Cùng định dạng stat. |
| FS-004 | `stat:/etc/shadow` | Chỉ metadata. |
| FS-005 | `stat:/etc/gshadow` | Chỉ metadata. |
| FS-006 | `stat:/etc/shells` | Chỉ metadata. |
| FS-007 | `stat:/etc/security/opasswd`, `stat:/etc/security/opasswd.old` | Hai lệnh độc lập, giữ cả lỗi của file tùy chọn vắng mặt. |
| FS-008 | `scan_mounts`, `find_ww_file:<mount>`, `find_ww_dir:<mount>`, `stat:<dir>` | Dùng general mount. Chỉ danh sách directory hoàn chỉnh mới kích hoạt stat, kể cả directory đã có sticky bit. |
| FS-009 | `scan_mounts`, `find_suid_sgid:<mount>` | Lọc mount theo bộ riêng, thu đường dẫn NUL của cả SUID và SGID. |
| FS-010 | `find_ssh_default`, `read_stat:<file>`, `include_lines:<file>`, `find_ssh_glob:<json>`, `stat:<file>` | File chính, drop-in mặc định và file Include phát hiện đệ quy. |
| FS-011 | `stat:<dir>`, `find_ssh_default`, `find_ssh_glob:<json>`, `find_ssh_dir_configs:<dir>` | Directory mặc định và directory cha trực tiếp của thành phần cuối của Include. Với `*.conf`, giữ thêm listing các file/link `.conf` theo Snapshot Parameters. Các bước duyệt ancestor chỉ phục vụ giải pattern. |
| FS-012 | `find_profile_scripts`, `read_stat:<path>`, `cat:<path>` | Hai tệp `/etc/profile`, `/etc/login.defs` và từng script `*.sh` phát hiện được. Giữ nội dung gốc. |
| FS-013, FS-014, FS-015 | `mount_options` | Nguồn B2 riêng cung cấp options cho ba rule `/tmp`. Trường hợp không có mount `/tmp` riêng vẫn giữ kết quả B2. |

## Quan hệ phụ thuộc

```mermaid
flowchart TD
    Start["collect_filesystem"] --> A["Stat bảy file cố định"]
    Start --> B1["findmnt inventory B1"]
    Start --> B2["findmnt options B2"]
    Start --> E["Nhóm SSH"]
    Start --> G["Nhóm umask"]
    B1 --> Gen["Lọc general mount"]
    B1 --> Suid["Lọc SUID và SGID"]
    Gen --> Four["Bốn find trên mỗi mount"]
    Four -->|find directory thành công| D["Stat từng directory"]
    Suid --> One["Find SUID và SGID"]
    E --> Main["File chính và find drop-in"]
    Main --> Pending["Hàng đợi file"]
    Pending --> Meta["Stat metadata từng path"]
    Pending --> Verified["Stat đọc, open, fstat"]
    Verified --> Awk["awk qua stdin"]
    Awk --> Glob["Giải từng thành phần Include"]
    Glob --> Dir["Stat directory và listing theo pattern"]
    Glob -->|phát hiện file| Pending
    G --> Sources["Hai nguồn cố định"]
    G --> Scripts["Find profile.d"]
    Sources --> Safe["Stat đọc, open, fstat"]
    Scripts -->|phát hiện script| Safe
    Safe --> Cat["cat qua stdin"]
```

Các nhánh độc lập chạy tuần tự. Lỗi file chính vẫn cho phép thu thập drop-in đã phát hiện. Lỗi tìm profile scripts vẫn cho phép đọc hai nguồn cố định. Lỗi stat quyền của file SSH không chặn lần stat xác minh riêng trước khi đọc. Mỗi lần thực thi lỗi có một bản ghi. Các bước phụ thuộc bị bỏ qua không sinh thêm lỗi.

## Kết quả từng ca bắt buộc

Mỗi ca F01–F70 gọi hàm public. Fixture mock quy định trước toàn bộ lệnh phải được gọi, argv, key, byte trả về và lệnh phải bỏ qua. Bài kiểm tra chung đối chiếu nguyên object, thuộc tính của từng CompletedProcess, toàn bộ tập key, timeout, locale, nguồn và số lượng lỗi, các descriptor đã mở, fstat và đóng. Cột lỗi đếm số mục trong `error` cho một lượt gọi. Khi một ca có nhiều bộ tham số, các bộ trong ca đó có cùng status và số lỗi.

| Ca | Tình huống | Đối chiếu theo đặc tả | Status quan sát | Số lỗi | Kết quả |
|---|---|---|---|---:|---|
| F01 | Tất cả stat thành công | success | `success` | 0 | Đạt |
| F02 | Một file cố định không tồn tại, stat nonzero | partial | `partial` | 1 | Đạt |
| F03 | Password history file không tồn tại | partial | `partial` | 1 | Đạt |
| F04 | stat Permission denied | partial | `partial` | 1 | Đạt |
| F05 | stat TimeoutExpired | partial | `partial` | 1 | Đạt |
| F06 | stat OSError | partial | `partial` | 1 | Đạt |
| F07 | JSON mount inventory hợp lệ | Đúng mount được phát hiện | `success` | 0 | Đạt |
| F08 | findmnt nonzero | Skip filesystem scan, partial | `partial` | 1 | Đạt |
| F09 | findmnt JSON lỗi | Ghi discovery error | `partial` | 1 | Đạt |
| F10 | General filter | Loại đúng mount target và fstype | `success` | 0 | Đạt |
| F11 | Mount /runtime | Không loại nhầm vì /run | `success` | 0 | Đạt |
| F12 | Mount có noexec/nosuid | Loại đúng khỏi nhóm FS-009 | `success` | 0 | Đạt |
| F13 | General và SUID filter khác nhau | Đúng phạm vi từng nhóm | `success` | 0 | Đạt |
| F14 | Mount trùng hoàn toàn | Không ghi đè hoặc quét thừa | `success` | 0 | Đạt |
| F15 | Mount trùng target, metadata mâu thuẫn | Không coi discovery hoàn chỉnh | `partial` | 1 | Đạt |
| F16 | Không có mount riêng /tmp | Giữ raw result, không ghi lỗi trạng thái này | `success` | 0 | Đạt |
| F17 | Nhiều mount đều quét thành công | Đủ dynamic key | `success` | 0 | Đạt |
| F18 | Không có file phù hợp | Giữ stdout rỗng | `success` | 0 | Đạt |
| F19 | Có unowned/ungrouped files | Giữ nguyên stdout | `success` | 0 | Đạt |
| F20 | Có world-writable directories | stat từng directory phát hiện | `success` | 0 | Đạt |
| F21 | Directory đã có sticky bit | Vẫn thu thập metadata | `success` | 0 | Đạt |
| F22 | File có đồng thời SUID và SGID | Giữ kết quả, không loại sai | `success` | 0 | Đạt |
| F23 | Một mount timeout | partial, tiếp tục mount khác | `partial` | 1 | Đạt |
| F24 | find nonzero nhưng có stdout | Giữ CompletedProcess | `partial` | 1 | Đạt |
| F25 | find thất bại | Không thực thi stat phụ thuộc từ danh sách không hoàn chỉnh | `partial` | 1 | Đạt |
| F26 | Path chứa dấu cách hoặc newline | Không làm hỏng tên file | `success` | 0 | Đạt |
| F27 | Path chứa byte không hợp lệ theo UTF-8 | Không làm mất đường dẫn | `success` | 0 | Đạt |
| F28 | NUL-delimited stdout sai cấu trúc | Ghi discovery error | `partial` | 1 | Đạt |
| F29 | Không có Include | Không sinh lỗi vì awk không match | `success` | 0 | Đạt |
| F30 | Include tuyệt đối | Đúng target | `success` | 0 | Đạt |
| F31 | Include tương đối | Đúng base directory | `success` | 0 | Đạt |
| F32 | Include sử dụng dấu bằng | Nhận diện đúng | `success` | 0 | Đạt |
| F33 | Nhiều pattern cùng dòng | Phát hiện đủ | `success` | 0 | Đạt |
| F34 | Quoted path có dấu cách | Không chia sai target | `success` | 0 | Đạt |
| F35 | Glob matching nhiều file | Thu thập đủ | `success` | 0 | Đạt |
| F36 | Glob không có kết quả | Phân biệt với lỗi discovery | `success` | 0 | Đạt |
| F37 | Glob nhiều thành phần directory | Đúng key và phạm vi | `success` | 0 | Đạt |
| F38 | Include lồng nhiều tầng | Discovery tiếp tục | `success` | 0 | Đạt |
| F39 | File Include trùng lặp | Không xử lý vòng lặp vô hạn | `success` | 0 | Đạt |
| F40 | Include tạo chu trình | Kết thúc an toàn | `success` | 0 | Đạt |
| F41 | Symlink đến regular file | Xác minh và đọc đúng đối tượng | `success` | 0 | Đạt |
| F42 | Symlink lỗi hoặc target biến mất | Ghi lỗi, không suy diễn | `partial` | 2 | Đạt |
| F43 | Cú pháp Include không hỗ trợ | Ghi discovery error | `partial` | 1 | Đạt |
| F44 | Glob discovery Permission denied | Không coi danh sách rỗng | `partial` | 1 | Đạt |
| F45 | Hai glob khác nhau trong cùng directory | Không ghi đè raw result | `success` | 0 | Đạt |
| F46 | Regular file | Đọc qua descriptor | `success` | 0 | Đạt |
| F47 | Regular empty file | Chấp nhận | `success` | 0 | Đạt |
| F48 | FIFO hoặc socket | Không đọc | `partial` | 1 | Đạt |
| F49 | Directory | Không đọc | `partial` | 1 | Đạt |
| F50 | os.open thất bại | Error, skip đọc | `partial` | 1 | Đạt |
| F51 | os.fstat thất bại | Error, đóng descriptor | `partial` | 1 | Đạt |
| F52 | Device ID thay đổi | Skip đọc | `partial` | 1 | Đạt |
| F53 | Inode thay đổi | Skip đọc | `partial` | 1 | Đạt |
| F54 | Đối tượng sau open không phải regular file | Skip đọc | `partial` | 1 | Đạt |
| F55 | cat/awk timeout | None, đóng descriptor | `partial` | 1 | Đạt |
| F56 | cat/awk nonzero | Giữ CompletedProcess, đóng descriptor | `partial` | 1 | Đạt |
| F57 | Đọc thành công hai file cố định | Giữ raw bytes | `success` | 0 | Đạt |
| F58 | Không có script .sh | Discovery thành công nếu find trả 0 | `success` | 0 | Đạt |
| F59 | Có nhiều script | Đọc toàn bộ script được phát hiện | `success` | 0 | Đạt |
| F60 | Một script không đọc được | partial, tiếp tục script khác | `partial` | 1 | Đạt |
| F61 | Script có umask symbolic | Không chuẩn hóa | `success` | 0 | Đạt |
| F62 | Script chứa command có side effect | Không thực thi nội dung | `success` | 0 | Đạt |
| F63 | Tất cả nhóm thành công | success | `success` | 0 | Đạt |
| F64 | Một nhóm thất bại | partial | `partial` | 1 | Đạt |
| F65 | Tất cả command thất bại | error | `error` | 16 | Đạt |
| F66 | Chỉ một nhóm có kết quả thành công | partial | `partial` | 15 | Đạt |
| F67 | Returncode 0 nhưng stderr có nội dung | success | `success` | 0 | Đạt |
| F68 | Command nonzero có stdout từng phần | partial | `partial` | 1 | Đạt |
| F69 | Discovery thành công nhưng không có target | success nếu không có lỗi khác | `success` | 0 | Đạt |
| F70 | Environment ban đầu LANGUAGE khác C | Cả hai biến được ghi đè thành C | `success` | 0 | Đạt |

## Ca bổ sung và kiểm thử với công cụ thật

| Loại | Tình huống | Kết quả quan sát |
|---|---|---|
| 5 unit test mock | Stat đọc sai định dạng, find drop-in timeout cùng Include có một pattern không hỗ trợ, glob có cùng component ở vị trí trung gian và cuối, mount có metadata thiếu, B2 timeout độc lập | Đạt 5/5. Đường dẫn đã xác định vẫn được xử lý, lỗi chỉ chặn bước phụ thuộc và các lần find có bộ lọc khác nhau giữ key riêng. |
| Fixture với GNU find/stat | Directory sticky có dấu cách, xuống dòng, byte `0xff` và ba cây prune dạng container | Chỉ các directory nằm trong phạm vi được stat. Cả tên gốc và mode `1777` được đối chiếu. |
| Fixture với stat/cat | Symlink tới regular file chứa byte không phải UTF-8 và NUL, file rỗng, FIFO và directory | Symlink đọc đúng byte. File rỗng có `stdout=b""`. FIFO và directory có reader `None`. |
| Fixture với GNU stat | Inode loại socket trong thư mục tạm, tạo bằng `os.mknod` | Stat trả `socket`, reader giữ `None` và ghi một lỗi. |
| Fixture thay file đúng thời điểm | Thay file sau stat, ngay trước open, bằng regular file khác rồi bằng FIFO | Cả hai bị chặn tại fstat. Kiểm tra lại descriptor sau khi trả về xác nhận đã đóng. |
| Tích hợp public entry point trong cây tạm | Chỉ thay đường dẫn nguồn và hai kết quả findmnt. Tất cả find/stat/awk/cat, open và fstat đều chạy thật. Cây có chu trình Include, symlink, umask script chứa lệnh tạo marker và một file rỗng có cả hai bit SUID/SGID với mode `6600` | Status `success`. Có evidence riêng cho hai alias, find thu đúng file hai bit, marker không xuất hiện. File thử nghiệm hai bit không có quyền thực thi. |
| Tích hợp trên host Debian | Hai lệnh findmnt thật với đúng argv ở B1 và B2 | Cả hai trả 0, JSON có các cột cần thiết. Chỉ kiểm tra cấu trúc. |
| Tích hợp với OpenSSH | `sshd -T -f` dùng host key tạm và marker `AcceptEnv`. So sánh 10 khai báo với kết quả awk và glob của Collector. Thêm một khai báo tương đối, đối chiếu đường dẫn với `sshd -ddd -T` | Đạt cả 11 bộ dữ liệu. Bao gồm dấu bằng, nhiều pattern, quote đơn/đôi, khoảng trắng escape, dấu `#` trong tên và comment cuối dòng, wildcard được escape, glob nhiều component, tên ẩn, quote được escape và glob không khớp. OpenSSH phân giải đường dẫn tương đối từ `/etc/ssh`. |

Môi trường chạy là Debian GNU/Linux 13, Python 3.12.16, GNU findutils 4.10.0, GNU coreutils 9.7, util-linux 2.41.5 và OpenSSH_10.0p2 Debian-7+deb13u4. Các fixture chỉ tạo và thay đổi file trong thư mục thử nghiệm. Bốn bộ hồi quy đạt gồm SSH 31/31, Users & Groups 22/22, Firewall 29/29 và Services 34/34.

Chạy lại từ thư mục chứa hai file mã nguồn và bộ test. Để chạy fixture quét general mount, đặt thư mục làm việc ngoài `/run`, `/tmp` và `/var/tmp`. OpenSSH integration dùng `/usr/sbin/sshd`, `ssh-keygen` và môi trường hỗ trợ `sshd -T`.

```sh
python3 -m unittest -v test_filesystem_collector
```

## Ba mẫu raw output

Dưới đây là ba giá trị trả về đầy đủ từ hàm public với dữ liệu mock. Mỗi mục có toàn bộ key của chính lượt gọi. Biểu diễn Python `CompletedProcess(...)` tương ứng với `subprocess.CompletedProcess`. Dữ liệu cấu hình và lỗi trong các mẫu đều là dữ liệu thử nghiệm.


### Success — inventory hợp lệ không có mount để quét

```python
{
    "status": 'success',
    "data": {
        'scan_mounts': CompletedProcess(args=['findmnt', '-D', '-k', '-J', '-l', '-o', 'FSTYPE,TARGET,OPTIONS'], returncode=0, stdout=b'{"filesystems": []}', stderr=b''),
        'mount_options': CompletedProcess(args=['findmnt', '-k', '-J', '-l', '-o', 'TARGET,OPTIONS'], returncode=0, stdout=b'{"filesystems": [{"target": "/", "options": "rw"}]}', stderr=b''),
        'find_ssh_default': CompletedProcess(args=['find', '-H', '/etc/ssh/sshd_config.d', '-xdev', '(', '-type', 'f', '-o', '-type', 'l', ')', '-name', '*.conf', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_profile_scripts': CompletedProcess(args=['find', '-H', '/etc/profile.d', '-maxdepth', '1', '(', '-type', 'f', '-o', '-type', 'l', ')', '-name', '*.sh', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'stat:/etc/passwd': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/passwd'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/group': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/group'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/shadow': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/shadow'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/gshadow': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/gshadow'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/shells': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/shells'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/security/opasswd': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/security/opasswd'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/security/opasswd.old': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/security/opasswd.old'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/ssh/sshd_config': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/ssh/sshd_config'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/ssh/sshd_config.d': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/ssh/sshd_config.d'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'cat:/etc/profile': CompletedProcess(args=['cat'], returncode=0, stdout=b'umask 022\n', stderr=b''),
        'cat:/etc/login.defs': CompletedProcess(args=['cat'], returncode=0, stdout=b'', stderr=b''),
        'read_stat:/etc/ssh/sshd_config': CompletedProcess(args=['stat', '-L', '-c', '%d %i %F', '--', '/etc/ssh/sshd_config'], returncode=0, stdout=b'1 100 regular file\n', stderr=b''),
        'read_stat:/etc/profile': CompletedProcess(args=['stat', '-L', '-c', '%d %i %F', '--', '/etc/profile'], returncode=0, stdout=b'1 101 regular file\n', stderr=b''),
        'read_stat:/etc/login.defs': CompletedProcess(args=['stat', '-L', '-c', '%d %i %F', '--', '/etc/login.defs'], returncode=0, stdout=b'1 102 regular file\n', stderr=b''),
        'include_lines:/etc/ssh/sshd_config': CompletedProcess(args=['awk', 'tolower($0) ~ /^[[:blank:]]*include([[:blank:]=]|$)/'], returncode=0, stdout=b'', stderr=b''),
    },
    "error": [
    ],
}
```

### Partial — hai mount quét xong, phép tìm nouser trên /var timeout

```python
{
    "status": 'partial',
    "data": {
        'scan_mounts': CompletedProcess(args=['findmnt', '-D', '-k', '-J', '-l', '-o', 'FSTYPE,TARGET,OPTIONS'], returncode=0, stdout=b'{"filesystems": [{"target": "/", "fstype": "ext4", "options": "rw"}, {"target": "/home", "fstype": "ext4", "options": "rw"}, {"target": "/var", "fstype": "ext4", "options": "rw"}]}', stderr=b''),
        'mount_options': CompletedProcess(args=['findmnt', '-k', '-J', '-l', '-o', 'TARGET,OPTIONS'], returncode=0, stdout=b'{"filesystems": [{"target": "/", "options": "rw"}]}', stderr=b''),
        'find_ssh_default': CompletedProcess(args=['find', '-H', '/etc/ssh/sshd_config.d', '-xdev', '(', '-type', 'f', '-o', '-type', 'l', ')', '-name', '*.conf', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_profile_scripts': CompletedProcess(args=['find', '-H', '/etc/profile.d', '-maxdepth', '1', '(', '-type', 'f', '-o', '-type', 'l', ')', '-name', '*.sh', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'stat:/etc/passwd': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/passwd'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/group': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/group'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/shadow': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/shadow'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/gshadow': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/gshadow'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/shells': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/shells'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/security/opasswd': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/security/opasswd'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/security/opasswd.old': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/security/opasswd.old'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/ssh/sshd_config': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/ssh/sshd_config'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'stat:/etc/ssh/sshd_config.d': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/ssh/sshd_config.d'], returncode=0, stdout=b'644 0 0 root\n', stderr=b''),
        'cat:/etc/profile': CompletedProcess(args=['cat'], returncode=0, stdout=b'', stderr=b''),
        'cat:/etc/login.defs': CompletedProcess(args=['cat'], returncode=0, stdout=b'', stderr=b''),
        'read_stat:/etc/ssh/sshd_config': CompletedProcess(args=['stat', '-L', '-c', '%d %i %F', '--', '/etc/ssh/sshd_config'], returncode=0, stdout=b'1 100 regular file\n', stderr=b''),
        'read_stat:/etc/profile': CompletedProcess(args=['stat', '-L', '-c', '%d %i %F', '--', '/etc/profile'], returncode=0, stdout=b'1 101 regular file\n', stderr=b''),
        'read_stat:/etc/login.defs': CompletedProcess(args=['stat', '-L', '-c', '%d %i %F', '--', '/etc/login.defs'], returncode=0, stdout=b'1 102 regular file\n', stderr=b''),
        'include_lines:/etc/ssh/sshd_config': CompletedProcess(args=['awk', 'tolower($0) ~ /^[[:blank:]]*include([[:blank:]=]|$)/'], returncode=0, stdout=b'', stderr=b''),
        'find_nouser:/': CompletedProcess(args=['find', '/', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '(', '-type', 'f', '-o', '-type', 'd', ')', '-nouser', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_nogroup:/': CompletedProcess(args=['find', '/', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '(', '-type', 'f', '-o', '-type', 'd', ')', '-nogroup', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_ww_file:/': CompletedProcess(args=['find', '/', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '-type', 'f', '-perm', '-0002', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_ww_dir:/': CompletedProcess(args=['find', '/', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '-type', 'd', '-perm', '-0002', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_suid_sgid:/': CompletedProcess(args=['find', '/', '-xdev', '-type', 'f', '(', '-perm', '-4000', '-o', '-perm', '-2000', ')', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_nouser:/home': CompletedProcess(args=['find', '/home', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '(', '-type', 'f', '-o', '-type', 'd', ')', '-nouser', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_nogroup:/home': CompletedProcess(args=['find', '/home', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '(', '-type', 'f', '-o', '-type', 'd', ')', '-nogroup', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_ww_file:/home': CompletedProcess(args=['find', '/home', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '-type', 'f', '-perm', '-0002', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_ww_dir:/home': CompletedProcess(args=['find', '/home', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '-type', 'd', '-perm', '-0002', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_suid_sgid:/home': CompletedProcess(args=['find', '/home', '-xdev', '-type', 'f', '(', '-perm', '-4000', '-o', '-perm', '-2000', ')', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_nouser:/var': None,
        'find_nogroup:/var': CompletedProcess(args=['find', '/var', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '(', '-type', 'f', '-o', '-type', 'd', ')', '-nogroup', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_ww_file:/var': CompletedProcess(args=['find', '/var', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '-type', 'f', '-perm', '-0002', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_ww_dir:/var': CompletedProcess(args=['find', '/var', '-xdev', '(', '-path', '*/containers/storage/*', '-o', '-path', '*/containerd/*', '-o', '-path', '*/kubelet/*', '-o', '-path', '/sys/*', '-o', '-path', '/snap/*', '-o', '-path', '/boot/efi/*', ')', '-prune', '-o', '-type', 'd', '-perm', '-0002', '-print0'], returncode=0, stdout=b'', stderr=b''),
        'find_suid_sgid:/var': CompletedProcess(args=['find', '/var', '-xdev', '-type', 'f', '(', '-perm', '-4000', '-o', '-perm', '-2000', ')', '-print0'], returncode=0, stdout=b'', stderr=b''),
    },
    "error": [
        "find_nouser:/var: Command '['find', '/var']' timed out after 13 seconds",
    ],
}
```

### Error — mọi command thực thi đều trả nonzero

```python
{
    "status": 'error',
    "data": {
        'scan_mounts': CompletedProcess(args=['findmnt', '-D', '-k', '-J', '-l', '-o', 'FSTYPE,TARGET,OPTIONS'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'mount_options': CompletedProcess(args=['findmnt', '-k', '-J', '-l', '-o', 'TARGET,OPTIONS'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'find_ssh_default': CompletedProcess(args=['find', '-H', '/etc/ssh/sshd_config.d', '-xdev', '(', '-type', 'f', '-o', '-type', 'l', ')', '-name', '*.conf', '-print0'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'find_profile_scripts': CompletedProcess(args=['find', '-H', '/etc/profile.d', '-maxdepth', '1', '(', '-type', 'f', '-o', '-type', 'l', ')', '-name', '*.sh', '-print0'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'stat:/etc/passwd': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/passwd'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'stat:/etc/group': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/group'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'stat:/etc/shadow': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/shadow'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'stat:/etc/gshadow': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/gshadow'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'stat:/etc/shells': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/shells'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'stat:/etc/security/opasswd': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/security/opasswd'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'stat:/etc/security/opasswd.old': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/security/opasswd.old'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'stat:/etc/ssh/sshd_config': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/ssh/sshd_config'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'stat:/etc/ssh/sshd_config.d': CompletedProcess(args=['stat', '-Lc', '%a %u %g %G', '--', '/etc/ssh/sshd_config.d'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'cat:/etc/profile': None,
        'cat:/etc/login.defs': None,
        'read_stat:/etc/ssh/sshd_config': CompletedProcess(args=['stat', '-L', '-c', '%d %i %F', '--', '/etc/ssh/sshd_config'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'read_stat:/etc/profile': CompletedProcess(args=['stat', '-L', '-c', '%d %i %F', '--', '/etc/profile'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'read_stat:/etc/login.defs': CompletedProcess(args=['stat', '-L', '-c', '%d %i %F', '--', '/etc/login.defs'], returncode=1, stdout=b'', stderr=b'fixture failure'),
        'include_lines:/etc/ssh/sshd_config': None,
    },
    "error": [
        'stat:/etc/passwd: exit 1',
        'stat:/etc/group: exit 1',
        'stat:/etc/shadow: exit 1',
        'stat:/etc/gshadow: exit 1',
        'stat:/etc/shells: exit 1',
        'stat:/etc/security/opasswd: exit 1',
        'stat:/etc/security/opasswd.old: exit 1',
        'scan_mounts: exit 1',
        'mount_options: exit 1',
        'stat:/etc/ssh/sshd_config: exit 1',
        'stat:/etc/ssh/sshd_config.d: exit 1',
        'find_ssh_default: exit 1',
        'read_stat:/etc/ssh/sshd_config: exit 1',
        'find_profile_scripts: exit 1',
        'read_stat:/etc/profile: exit 1',
        'read_stat:/etc/login.defs: exit 1',
    ],
}
```

## Phạm vi có thể xác minh từ raw

| Tình huống | Biểu hiện trong data | Cách sử dụng về sau |
|---|---|---|
| Discovery thành công, không có target | CompletedProcess rc 0 với inventory hợp lệ hoặc danh sách `-print0` rỗng | Có thể xác nhận phạm vi rỗng của đúng phép discovery ấy. |
| Có target trong discovery | JSON hợp lệ hoặc record đường dẫn kết thúc NUL | Từ quy tắc lọc và tách đường dẫn, tái lập các key cần có. |
| Scan một mount hoàn tất | CompletedProcess rc 0 | Phân biệt stdout rỗng với tập kết quả của riêng mount đó. |
| Lệnh thất bại dù có stdout | CompletedProcess rc khác 0 với stdout/stderr gốc | Stdout có thể chỉ là một phần. Không sử dụng nó để lên lịch stat cho directory. |
| Timeout hoặc OSError | Key đã biết có giá trị `None`, thông báo mang ID trong `error` | Không tính lệnh đó là đã thu thập xong. |
| Stat thất bại hoặc sai đối tượng | Có raw stat hoặc `None` tại `read_stat:<path>`, reader tương ứng giữ `None` | Có thể xác định nguồn đọc còn thiếu. Kết quả fstat không có một trường raw riêng. |
| JSON, output NUL hoặc Include không thể diễn giải | CompletedProcess thành công vẫn giữ nguyên, có lỗi discovery và status `partial` nếu còn lệnh thành công | Phải xét khả năng tái dựng phạm vi. Không suy ra danh sách evidence toàn hệ thống rỗng. |

Cùng một key `None` có thể xuất hiện khi lệnh bị bỏ qua sau lỗi phụ thuộc, phát sinh exception hoặc không vượt qua bước xác minh FD. Parser có thể đối chiếu discovery và kết quả liên quan để phát hiện evidence thiếu. Một số nguyên nhân chỉ có trong ghi chú lỗi cho người đọc. Contract không lưu kết quả `fstat` hay stdout đã nhận trước exception timeout. Việc tái dựng phạm vi không yêu cầu chạy lại command hoặc ánh xạ chuỗi lỗi sang Rule Evidence.

## Các chi tiết do AI đề xuất và được người dùng duyệt

Các quyết định dưới đây mang nguồn gốc **AI_PROPOSED_APPROVED** theo đặc tả bàn giao.

| Phần thiết kế | Quyết định áp dụng |
|---|---|
| Mount Discovery | Dùng B1 để xác định mount cần scan. B2 lấy mount options độc lập cho FS-013 đến FS-015. Giữ nguyên cả hai raw result. |
| Mount Filtering | General và SUID/SGID dùng hai bộ lọc. General so khớp ranh giới đường dẫn và tiền tố fstype. SUID/SGID tách option theo dấu phẩy. Bản ghi trùng được dùng một lần. Mâu thuẫn trên target nào được ghi lỗi trên target ấy. |
| Dynamic Command IDs | Dùng `<id>:<path>`. Với glob, suffix là JSON compact của `[directory, component, filters]`. Ví dụ `find_ssh_glob:["/etc/ssh","*.conf",["!","-name",".*"]]`. Dành key trước khi chạy và tái sử dụng phép thu thập trùng trong một lần gọi. |
| Collection Coverage | Giữ raw discovery và kết quả từng target để đối chiếu phạm vi. Chỉ đầu ra thành công, hợp lệ mới điều khiển bước phụ thuộc. Bảo toàn dữ liệu từng phần khi rc khác 0. |
| SSH Include Discovery | Dùng awk trên FD đã xác minh, phân tách pattern, glob theo component, hàng đợi và nhận diện đối tượng bằng device/inode. Giữ bằng chứng cho từng alias. |
| Umask Discovery | Đọc hai nguồn cố định cùng các `*.sh` tìm được bằng cat qua FD. Nội dung shell, umask động và symbolic được giữ nguyên. |
| Timeout | Dùng `timeout` riêng cho từng lệnh, mặc định 30 giây, không retry. Cho phép người gọi điều chỉnh cho filesystem lớn. |

**Các chi tiết thuật toán do AI đề xuất khi hiện thực đặc tả.** Inventory có target hợp lệ nhưng thiếu fstype/options hoặc có metadata mâu thuẫn thì bỏ các scan phụ thuộc của riêng target đó. Nếu cấu trúc inventory không cho biết target nào bị ảnh hưởng, bỏ toàn bộ scan B1 của lượt đó. Với Include, từng alias được stat và đọc riêng để có raw evidence. Khi cặp `(device/inode, bytes các dòng Include)` đã được mở rộng, Collector bỏ lần mở rộng trùng. Danh sách `*.conf` ở directory cha là raw bổ sung. Các match của glob E5 mới quyết định file nào đi tiếp từ pattern đó, nên một listing rộng hơn không tự kéo file ẩn hoặc file ngoài pattern vào hàng đợi. Nếu một pattern có expansion không hỗ trợ, các pattern độc lập đã tách được vẫn được xử lý.

## Giới hạn và ca chưa kiểm thử

- Lượt thử chạy dưới UID 1000. Chưa quét end-to-end toàn bộ `/` bằng root trên máy Ubuntu/Debian triển khai thật. Lỗi permission, timeout theo mount và phần lớn execution exception được kích hoạt bằng mock. Các kết quả đó xác nhận cách xử lý lỗi.
- Mount inventory và các bộ lọc quyết định phạm vi quan sát. `-xdev` xét device của filesystem. Chưa kiểm chứng mọi trường hợp bind mount cùng device, overlay lồng nhau, network filesystem hay mount thay đổi giữa hai lần findmnt. Bộ lọc chọn mount để bắt đầu quét. Khi một đường dẫn như `/tmp` chỉ là directory trên cùng device với `/`, lệnh find từ `/` vẫn có thể đi vào đó theo đúng biểu thức prune đã chốt.
- Snapshot không nguyên tử. Xác minh device/inode và loại file diễn ra ngay trước awk/cat. Nội dung của cùng inode có thể thay đổi trong lúc đọc. Không kiểm tra lại giờ sửa, kích thước hoặc inode sau khi đọc.
- SSH discovery chỉ phục vụ tìm nguồn audit. Đã đối chiếu tập cú pháp ghi ở trên với một phiên bản OpenSSH. Chưa bao phủ mọi cú pháp, mọi bản phân phối hay từng ngữ cảnh Match. Cú pháp bị phát hiện ngoài tập hỗ trợ, chẳng hạn tilde, expansion dùng ngoặc nhọn hoặc command substitution, sinh lỗi discovery. Lỗi quote làm phần còn lại của dòng đó không thể tách đáng tin cậy.
- `capture_output` giữ toàn bộ stdout/stderr trong RAM. Timeout 30 giây áp dụng từng subprocess, không giới hạn tổng thời gian cả Collector. Chưa benchmark filesystem dung lượng lớn hoặc quá trình quét kéo dài.
- Umask thu được là nội dung file nguồn. Giá trị sau khi shell thực thi, manual review SUID/SGID, đánh giá compliance và remediation thuộc các bước khác.
