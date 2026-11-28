# Cây quyết định

1. **Chỉ có ZIP/VHD hoặc bundle trên đĩa.** Mức 10. Không suy ra đã chạy. Tìm image-load, lịch sử tiến trình và Run.
2. **Tên worker, Prefetch/UserAssist, biến thể tên hoặc Run chưa khớp hash.** Mức 20. Bảo toàn và đối chiếu đường dẫn, thời gian, provenance.
3. **Sysmon ghi nhận hash độc hại khi tạo tiến trình hoặc nạp DLL.** Mức 30. Đã có bằng chứng thực thi lịch sử. Đánh giá cả rủi ro tài khoản.
4. **Tiến trình/module hiện tại hoặc Run có đích xác nhận.** Mức 40. Thu thập, audit và quyết định remediation hay cài sạch.
5. **Có tiêu chí nghiêm trọng.** Mức 50. Dừng tự động sửa. Chuyển sang quy trình cài sạch và bảo toàn bằng chứng.
6. **Đã cách ly.** So sánh baseline và post-remediation. Reboot rồi chạy Verify. Kiểm tra thêm một vòng trước khi kết luận không còn tìm thấy IOC và persistence đã biết trong phạm vi kiểm tra.
7. **Tool error hoặc vùng không đọc được.** Mức 90 cho lỗi cấp công cụ. Coverage issues có thể đi kèm mã khác. Không diễn giải thiếu dữ liệu như bằng chứng vắng mặt.
