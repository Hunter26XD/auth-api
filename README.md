# Auth API — register / login / me (Node + Express)

## Chạy
```bash
npm install
# Windows PowerShell:  $env:JWT_SECRET="chuoi-ngau-nhien-it-nhat-32-ky-tu"; npm start
JWT_SECRET=chuoi-ngau-nhien-it-nhat-32-ky-tu npm start
bash demo.sh        # (Git Bash/WSL) chạy toàn bộ luồng và in log
```

## Endpoint
| Method | Path | Mô tả |
|---|---|---|
| POST | /register | `{email, password}` → lưu email + hash bcrypt (cost 12). 201 / 400 / 409 |
| POST | /login | Trả JWT HS256 hết hạn sau 15 phút. Sai email hay sai mật khẩu đều trả 401 `"Email hoặc mật khẩu không đúng"` |
| GET | /me | Header `Authorization: Bearer <token>`. Thiếu/sai/hết hạn → 401 |

## Bảo mật đã áp dụng
- Mật khẩu chỉ lưu dưới dạng hash bcrypt (có salt riêng cho từng người).
- Thông điệp lỗi đăng nhập thống nhất + so sánh với hash giả khi email không tồn tại để thời gian phản hồi tương đương (chống dò email).
- `jwt.verify` ghim `algorithms: ["HS256"]` để chặn token `alg: none`.
- Rate limit theo email: 5 lần sai trong 15 phút (cửa sổ trượt) → 429 kèm `Retry-After`. Khóa áp dụng cả với email chưa đăng ký; đăng nhập đúng thì reset bộ đếm.

## Giới hạn (phạm vi bài tập)
- Dữ liệu người dùng và bộ đếm lỗi nằm trong RAM: restart là mất; nhiều instance thì cần DB/Redis.
- Khóa theo email cho phép kẻ xấu cố tình khóa tài khoản người khác; thực tế nên kết hợp thêm giới hạn theo IP và CAPTCHA.
