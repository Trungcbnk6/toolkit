# DLeona Windows Response Kit

Gói chạy cục bộ trên Windows để thu thập bằng chứng, phát hiện và cách ly có kiểm soát. Dùng Windows PowerShell 5.1 x64, mở bằng đúng tài khoản hoặc Administrator khi cần module, event log và nhiều hive đã nạp. Giữ nguyên ExecutionPolicy của tổ chức. Kiểm tra `FILE-MANIFEST.sha256` với bản manifest đáng tin cậy. Duy trì cách ly mạng theo quy trình của tổ chức. Gói không chứa PE từ mẫu.

Chạy audit trước. Thay đường dẫn mẫu bằng thư mục thực tế nếu biết.

```powershell
.\Invoke-DLeonaResponse.ps1 -Collect -Audit -OutputPath 'C:\IR\DLeona' -AdditionalRoots 'C:\Path\To\SuspectFolder'
```

Đọc `evidence.json`, `detection.json`, `audit-plan.json` và coverage issues. Không chuyển sang sửa nếu gặp tiêu chí [cài sạch](REIMAGE-CRITERIA.md).

Sau khi xem audit và xác nhận đường dẫn evidence phù hợp, chạy có chủ đích.

```powershell
.\Remove-DLeona.ps1 -Remediate -ForceConfirmedOnly -OutputPath 'C:\IR\DLeona' -EvidencePath 'C:\IR\DLeona\evidence-REPLACE' -QuarantinePath 'C:\DLeonaQuarantine' -AdditionalRoots 'C:\Path\To\SuspectFolder'
```

Sau khi reboot, dùng baseline detector trước khi sửa và quarantine run mà remediator in ra.

```powershell
.\Verify-DLeonaRemoval.ps1 -BaselinePath 'C:\IR\DLeona\detect-REPLACE' -QuarantineRunPath 'C:\DLeonaQuarantine\quarantine-REPLACE' -OutputPath 'C:\IR\DLeona'
```

Chạy lần hai sau khi đăng nhập và hoàn thành kiểm tra Defender. Dùng `-SecondPostBootPass` chỉ khi đã so sánh cả hai kết quả. Đọc [hướng dẫn thao tác](OPERATOR-GUIDE.md), [giới hạn](TECHNICAL-LIMITATIONS.md) và [khôi phục tài khoản](ACCOUNT-RECOVERY.md).
