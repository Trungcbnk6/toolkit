# Hướng dẫn thao tác

## Thu thập và kiểm tra

1. Giữ máy cách ly mạng theo quy trình IR. Chọn thư mục lưu evidence cục bộ có ACL phù hợp và đủ chỗ. Báo cáo chứa dữ liệu vận hành, tên người dùng và đường dẫn. Không công khai ZIP collector.
2. Collector hỗ trợ `-OutputPath`, `-IncludeEventLogs`, `-IncludePrefetch`, `-VerboseLogging` và `-AdditionalRoots`. Lưu manifest và ZIP cùng hồ sơ vụ việc.
3. Detector có `-Quick` mặc định, `-Full`, `-IncludeHistoricalArtifacts`, `-ScanAllFixedDrives`, `-AdditionalRoots` và catalog ghim SHA-256. Full thêm cây Users và bỏ giới hạn độ sâu. Dùng `-ScanAllFixedDrives` cùng audit, remediation và verify để giữ phạm vi quét mọi ổ cố định. Báo cáo liệt kê các root và số lượt tệp đã duyệt. Nếu biết thư mục trên ổ tháo rời đang gắn, thêm `-AdditionalRoots` với đường dẫn cục bộ. Ổ đã rút không nằm trong phạm vi. Không gắn lại VHD mẫu. Chạy detector trực tiếp để nhận exit code 0/10/20/30/40/50/90. Exit 0 gắn nhãn Clean theo hợp đồng, chỉ có nghĩa không có bằng chứng từ phần được khảo sát. Xem `CoverageIssues`.
4. Để quét offline, dùng `.\Detect-DLeona.ps1 -Full -OfflineRoot E:\ -OutputPath C:\IR\DLeona`. Gắn ổ theo quy trình pháp chứng của tổ chức, tốt nhất ở chế độ chỉ đọc. Chế độ này khảo sát hệ thống tệp thay vì sửa hay nạp hive.

## Cách ly và phục hồi

- `-AuditOnly` là mặc định. `-Remediate -WhatIf` vẫn ghi báo cáo audit, không đổi file, process hoặc registry. Remediation yêu cầu Administrator, evidence cùng host và boot trong vòng bốn giờ, đường dẫn nguồn cố định cục bộ, quarantine NTFS cùng ổ với tất cả file ứng viên và xác nhận ShouldProcess. `-ForceConfirmedOnly` ghi rõ lựa chọn vốn là mặc định bắt buộc.
- Restore point mặc định được thử. Nếu thất bại, lệnh dừng. Chỉ dùng `-NoRestorePoint` sau khi đọc lỗi và chấp nhận dựa vào quarantine. Cùng một lần chạy không hỗ trợ nhiều ổ lưu artefact.
- Chỉ xóa Run REG_SZ đã xác nhận trong hive SID đã nạp. `FirstDone` để nguyên làm bằng chứng. Task, service, WMI và persistence ngoài phạm vi cần điều tra riêng. Công cụ không dừng trình duyệt chỉ vì có DLL tiêm. File đang khóa có thể khiến remediation chưa hoàn tất.
- Lưu bản digest rollback mà remediator in ra ở vị trí độc lập. Digest SHA-256 ghim nội dung, không phải chữ ký số. Không lấy digest xác thực duy nhất từ chính thư mục bị nghi sửa. Rollback có thể khôi phục mã độc và autostart. Chỉ chạy khi cần phục hồi có chủ đích trong môi trường cách ly.

```powershell
.\Rollback-DLeona.ps1 -QuarantinePath 'C:\DLeonaQuarantine\quarantine-REPLACE' -ManifestSHA256 'REPLACE_WITH_RECORDED_SHA256' -ConfirmRollback -WhatIf
```

## Quy trình Defender

Sau khi bảo toàn bằng chứng và theo chính sách kết nối của tổ chức, cập nhật security intelligence trong Windows Security. Chạy Full Scan, tiếp theo Microsoft Defender Offline Scan để kiểm tra trong lần khởi động riêng. Chạy Microsoft Safety Scanner ở chế độ Full Scan nếu đã lấy bản chính thức theo quy trình được duyệt. Có thể dùng scanner second-opinion nếu tổ chức cho phép. Sau reboot, xem Protection History rồi chạy Verify. Kit chỉ đọc trạng thái và kết quả Defender. Kết quả không phát hiện của Defender không chứng minh hệ thống đáng tin cậy hoàn toàn.

## Xóa vĩnh viễn tệp xác nhận trong quarantine

`Clear-DLeonaQuarantine.ps1` mặc định chỉ in danh sách. Dùng kết quả Verify sau reboot đã hoàn thành lượt thứ hai với `-SecondPostBootPass -PreviousVerificationPath` trỏ đến báo cáo Verify lượt đầu, đường dẫn quarantine run và digest rollback đã lưu độc lập. Chỉ khi không còn cần bằng chứng hoặc rollback, thêm `-PurgeConfirmed -WhatIf` để xem trước. Bỏ `-WhatIf` mới cho phép xóa. Chỉ các hash độc hại đã xác nhận trong quarantine đủ điều kiện. Tệp hợp pháp, nhật ký và manifest được giữ lại. Sau purge, rollback đầy đủ của lượt xử lý có thể không còn khả dụng.

## Đọc audit trên máy đã được Defender cách ly DLL

- `audit-plan.json` liệt kê `Files` và `Registry` đủ điều kiện xử lý. `ReviewOnly` liệt kê mục còn đáng ngờ. Nếu không có mục đủ điều kiện, chuyển sang bước xác minh sau reboot. Giữ baseline của lần audit trước reboot.
- Với Run chưa xác nhận, đọc dữ liệu thực và trạng thái đích. Một tên worker, DLL lẻ tại thư mục worker đã quan sát, hoặc bộ dấu chuỗi PdfFilter/PdfSearch có hash mới cần điều tra thủ công. Kiểm tra coverage riêng.
- Bản ghi sự kiện Defender 1116/1117 có tên worker và DLL giúp xác định thời điểm sự cố và hành động của Defender. Prefetch, UserAssist và sự kiện cũ có thể tồn tại sau xử lý. DNS hoặc tên ZIP chỉ mô tả ngữ cảnh. Giữ các mục đó trong hồ sơ.
- Verify báo `Verification incomplete` nếu có lỗi quét chưa giải quyết hoặc trạng thái Defender không kiểm tra được. Mở `detection.txt` để xem đường dẫn và lỗi cụ thể. Một thư mục được Windows bảo vệ có thể giải thích lỗi truy cập. Tránh đổi ACL để ép công cụ đọc. Nếu thấy worker hoặc DLL quay lại, giữ máy cách ly và bảo toàn báo cáo mới.
