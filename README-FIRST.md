# DLeona Windows Response Kit

Gói chạy cục bộ trên Windows để thu thập bằng chứng, phát hiện và cách ly có kiểm soát. Dùng Windows PowerShell 5.1 x64, mở bằng đúng tài khoản hoặc Administrator khi cần module, event log và nhiều hive đã nạp. Giữ nguyên ExecutionPolicy của tổ chức. Kiểm tra `FILE-MANIFEST.sha256` với bản manifest đáng tin cậy. Duy trì cách ly mạng theo quy trình của tổ chức. Gói không chứa PE từ mẫu.

Để rà toàn bộ ổ cố định đang gắn, chạy audit dưới đây bằng PowerShell x64 với quyền Administrator. Bộ thu thập lấy snapshot có giới hạn trước khi audit quét toàn ổ. Đọc báo cáo ngay cả khi một vùng bị từ chối truy cập.

```powershell
.\Invoke-DLeonaResponse.ps1 -Collect -Audit -OutputPath 'C:\IR\DLeona' -ScanAllFixedDrives
```

Đọc `evidence.json`, `detection.json`, `audit-plan.json` và coverage issues. Không chuyển sang sửa nếu gặp tiêu chí [cài sạch](REIMAGE-CRITERIA.md).

Sau khi xem audit và xác nhận đường dẫn evidence phù hợp, chạy có chủ đích.

```powershell
.\Remove-DLeona.ps1 -Remediate -ForceConfirmedOnly -OutputPath 'C:\IR\DLeona' -EvidencePath 'C:\IR\DLeona\evidence-REPLACE' -QuarantinePath 'C:\DLeonaQuarantine' -ScanAllFixedDrives
```

Sau khi reboot, dùng baseline detector trước khi sửa và quarantine run mà remediator in ra.

```powershell
.\Verify-DLeonaRemoval.ps1 -BaselinePath 'C:\IR\DLeona\detect-REPLACE' -QuarantineRunPath 'C:\DLeonaQuarantine\quarantine-REPLACE' -OutputPath 'C:\IR\DLeona'
```

Nếu tự gỡ Run bằng tay và chưa dùng quarantine của kit, bỏ tham số `-QuarantineRunPath`. Sau khi đăng nhập, đọc `verification.json` của lượt đầu. Khi thấy `Second verification pending`, chạy lại cùng lệnh Verify trong cùng lần khởi động và thêm `-SecondPostBootPass -PreviousVerificationPath 'C:\IR\DLeona\detect-THU-MUC-VERIFY-LAN-1'`. Dùng cùng baseline và cùng quarantine cho hai lượt. Xem `CoverageIssues` nếu kết quả là `Verification incomplete`. Đọc [hướng dẫn thao tác](OPERATOR-GUIDE.md), [giới hạn](TECHNICAL-LIMITATIONS.md) và [khôi phục tài khoản](ACCOUNT-RECOVERY.md).
