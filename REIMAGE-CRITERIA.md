# Tiêu chí cài sạch Windows

Kết luận **Reimage required** khi bằng chứng cho thấy ít nhất một điều kiện dưới đây. Dừng tự động khắc phục và bảo toàn bằng chứng.

- Driver kernel chưa rõ nguồn gốc có liên hệ sự cố, rootkit/bootkit hoặc thay đổi MBR/BCD bất thường.
- Mã độc chạy dưới SYSTEM, can thiệp LSASS, hoặc thay thế thành phần Windows/thư mục hệ thống.
- Payload giai đoạn hai chưa định danh, IOC biến thể/polymorphic có liên hệ sự cố, hoặc process/module liên quan không thể định danh.
- File độc hại hoặc persistence được xác nhận đã biến mất sau remediation rồi quay lại sau reboot.
- Defender bị vô hiệu hóa hoặc bị sửa trong sự cố mà chưa xác định được đầy đủ thay đổi.
- Artefact liên quan đã xác nhận không thể truy cập/xử lý, hoặc bằng chứng cho thấy nhiều tài khoản Windows bị ảnh hưởng.
- Máy phục vụ tài chính/đầu tư quan trọng và không thể xác định phạm vi xâm nhập.

Detector nhận diện trực tiếp một số trường hợp như hash trong Windows, mã độc chạy dưới SYSTEM/LSASS, hoặc artefact xác nhận ngoài phạm vi. Verify kiểm tra sự trở lại có baseline. Dùng `-ReimageCriteriaObserved` trên detector hoặc verifier để ghi tiêu chí đã được điều tra viên xác nhận ngoài khả năng script. Defender có thể bị tắt hợp lệ do quản trị hoặc AV khác. Verifier chọn mức thận trọng khi có baseline nhiễm xác nhận và bảo vệ đang tắt. Kiểm chứng với chính sách thực tế.
