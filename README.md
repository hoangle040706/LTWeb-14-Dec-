# JWT Demo

Ví dụ môn Lập trình Web dùng Java 21, Spring Boot 3, Spring Security 6 và MySQL 8.4. Nimbus JOSE + JWT ký và xác thực access token HS256. Mỗi lượt đăng nhập có một bản ghi phiên trong MySQL để hỗ trợ làm mới và thu hồi token.

## Chạy trên máy

Nếu trang http://127.0.0.1:8005/login đã mở được và bạn đã có tài khoản demo, có thể đăng nhập ngay. Các bước dưới đây dành cho lần cấu hình một MySQL mới cho bài.

Trong terminal, mở MySQL bằng tài khoản quản trị. Ví dụ, tài khoản MySQL `root` dùng mật khẩu thì chạy:

```bash
mysql -u root -p
```

Chờ đến khi thấy dấu nhắc `mysql>` rồi dán khối SQL bên dưới. Nếu terminal báo `ERROR 1045` và quay về dấu `$`, hãy đăng nhập lại bằng tài khoản quản trị MySQL hợp lệ trước khi chạy SQL. Thay mật khẩu minh họa bằng mật khẩu riêng cho `jwt_app`.

```sql
CREATE DATABASE jwt_demo;
CREATE USER 'jwt_app'@'127.0.0.1' IDENTIFIED BY 'REPLACE_WITH_YOUR_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES
    ON jwt_demo.* TO 'jwt_app'@'127.0.0.1';
EXIT;
```

Khi quay về dấu nhắc `$`, chạy các lệnh Bash sau từ thư mục dự án. Hãy lưu khóa ký ở nơi riêng nếu cần dùng lại token sau khi khởi động lại. Lệnh dưới tạo một khóa mới cho phiên demo đầu tiên.

```bash
export DB_URL=jdbc:mysql://127.0.0.1:3306/jwt_demo
export DB_USERNAME=jwt_app
read -rsp 'Mật khẩu MySQL: ' DB_PASSWORD; export DB_PASSWORD; printf '\n'
export JWT_KEY_BASE64="$(openssl rand -base64 32)"
export APP_COOKIE_SECURE=false
mvn spring-boot:run
```

Mở http://127.0.0.1:8005/login. Ứng dụng mặc định lắng nghe trên địa chỉ loopback. Cấu hình `APP_COOKIE_SECURE=false` dành cho HTTP trên máy demo. Khi chạy qua HTTPS, giữ giá trị mặc định `true`. Flyway tạo và quản lý bảng, Hibernate xác minh schema khi khởi động. Đăng ký tài khoản qua API trước khi thử giao diện đăng nhập.

## Kiểm tra API với curl

Ví dụ dùng Bash, curl và `jq`. Với Postman, bật cookie jar, gọi `GET /auth/csrf`, rồi dùng `headerName` và `token` trả về làm header cho từng POST cùng cookie jar đó. Access token đi trong header `Authorization`.

```bash
BASE=http://127.0.0.1:8005
JAR=$(mktemp)
OLD_JAR=$(mktemp)
trap 'rm -f "$JAR" "$OLD_JAR"' EXIT

csrf() {
  local payload
  payload=$(curl -fsS -b "$JAR" -c "$JAR" "$BASE/auth/csrf") || return
  jq -r '.headerName + ": " + .token' <<< "$payload"
}

curl -fsS -b "$JAR" -c "$JAR" -H "$(csrf)" -H 'Content-Type: application/json' \
  -d '{"fullName":"Nguyễn Văn A","email":"demo@example.test","password":"Demo-password-42"}' "$BASE/auth/signup"

LOGIN=$(curl -fsS -b "$JAR" -c "$JAR" -H "$(csrf)" -H 'Content-Type: application/json' \
  -d '{"email":"demo@example.test","password":"Demo-password-42"}' "$BASE/auth/login")
AT=$(jq -er .token <<< "$LOGIN")
curl -fsS -H "Authorization: Bearer $AT" "$BASE/users/me"
curl -fsS -H "Authorization: Bearer $AT" "$BASE/users"

CSRF=$(csrf)
cp "$JAR" "$OLD_JAR"
REFRESHED=$(curl -fsS -b "$JAR" -c "$JAR" -H "$CSRF" -X POST "$BASE/auth/refresh")
NEW_AT=$(jq -er .token <<< "$REFRESHED")
curl -fsS -H "Authorization: Bearer $NEW_AT" "$BASE/users/me"

# Dùng lại refresh token cũ → 401
curl -sS -o /dev/null -w '%{http_code}\n' -b "$OLD_JAR" -H "$CSRF" -X POST "$BASE/auth/refresh"

CSRF=$(csrf)
cp "$JAR" "$OLD_JAR"
# Thu hồi phiên → 204
curl -sS -o /dev/null -w '%{http_code}\n' -b "$JAR" -c "$JAR" -H "$CSRF" -X POST "$BASE/auth/logout"
# Thử access token và refresh token đã thu hồi → 401
curl -sS -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $NEW_AT" "$BASE/users/me"
curl -sS -o /dev/null -w '%{http_code}\n' -b "$OLD_JAR" -H "$CSRF" -X POST "$BASE/auth/refresh"
```

Access token có thời hạn tối đa 15 phút. Cookie refresh đứng tên `refresh_token`, có `HttpOnly`, `SameSite=Strict` và đường dẫn `/auth`. Phiên refresh hết hạn sau 7 ngày tính từ lúc đăng nhập. Refresh thay thế token trong một giao dịch có khóa dòng. Logout chỉ thu hồi phiên chứa token được gửi. Các phiên khác của cùng người dùng tiếp tục hoạt động.

## Kiểm thử

```bash
mvn test
```

Để chạy kiểm thử tích hợp, tạo schema `jwt_demo_test` và cấp cho tài khoản test các quyền như schema demo. Bài test tự tạo và dọn dữ liệu của tài khoản thử; dùng schema kiểm thử riêng.

```bash
export TEST_DB_URL=jdbc:mysql://127.0.0.1:3306/jwt_demo_test
# DB_USERNAME và DB_PASSWORD cần được cấu hình cho tài khoản MySQL kiểm thử.
mvn verify -Pmysql-it
mvn dependency:tree -Dincludes=com.nimbusds:nimbus-jose-jwt,io.jsonwebtoken:*
```

Khi nộp bài, dùng repository mà giảng viên có quyền đọc rồi nộp link lên UTExLMS. Chỉ đưa cấu hình mẫu và mã nguồn lên GitHub. Giữ mật khẩu, khóa ký và token thử trên máy.
