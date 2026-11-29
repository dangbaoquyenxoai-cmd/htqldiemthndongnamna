# Hệ thống quản lý điểm sinh viên

Ứng dụng Next.js + Supabase cho quản trị đào tạo, giáo viên chủ nhiệm, giáo viên giảng dạy, nhập/chốt điểm và phúc khảo.

## Chạy cục bộ
1. Sao chép `.env.example` thành `.env.local` và điền URL + publishable key Supabase.
2. `npm install` · `npm run dev`

## Khởi tạo Admin đầu tiên
Mở `/setup`, đăng ký tài khoản quản trị đầu tiên. Sau khi xác minh email (nếu Supabase yêu cầu), đăng nhập và hoàn tất bước khởi tạo. Token bootstrap chỉ lưu ở server environment, không đưa vào trình duyệt.

## Quy tắc
- Người học không có tài khoản đăng nhập.
- Chỉ Admin và giáo viên đăng nhập.
- Giáo viên chủ nhiệm chỉ quản lý lớp được phân công; giáo viên giảng dạy chỉ xem học phần được phân công.
- Điểm đã chốt bị khóa; chỉ Admin được mở khóa kèm lý do. Lịch sử điểm và nhật ký thao tác được ghi tự động.
- Phân quyền dữ liệu thực thi tại PostgreSQL RLS.

## Cấu hình xác minh email

Trong Supabase Dashboard → Authentication → URL Configuration, đặt Site URL thành `https://htqldsv-thndnna.vercel.app` và thêm Redirect URL `https://htqldsv-thndnna.vercel.app/**` (cùng URL localhost nếu phát triển cục bộ). Mã đăng ký đã gửi redirect về `/setup` hoặc `/login` trên domain này.
