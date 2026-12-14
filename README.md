# Xác thực JWT và quản lý phiên đăng nhập

Bài tập môn Lập trình Web triển khai luồng đăng ký, đăng nhập, xem hồ sơ và danh sách người dùng bằng Spring Boot 3 và Spring Security 6. Nimbus JOSE + JWT thay thế JJWT trong ví dụ bài giảng để ký và xác minh access token HS256. MySQL lưu tài khoản và trạng thái phiên để hỗ trợ làm mới và thu hồi token.

## Cơ chế xác thực

- Đăng nhập thành công tạo một phiên trong bảng `token_sessions`. Access token là JWT có thời hạn tối đa 15 phút. Refresh token được gửi qua cookie `refresh_token` với `HttpOnly`, `SameSite=Strict` và đường dẫn `/auth`. MySQL lưu bản băm của refresh token.
- Mỗi lần refresh cấp một access token và một refresh token mới. Bản băm được cập nhật trong giao dịch có khóa dòng, nên refresh token cũ chỉ dùng được một lần. Hạn của phiên là 7 ngày tính từ lúc đăng nhập.
- Khi đăng xuất, ứng dụng ghi `revoked_at` vào MySQL. API được bảo vệ kiểm tra trạng thái phiên sau khi xác minh chữ ký JWT. Access token còn hạn và refresh token của phiên đã thu hồi đều bị từ chối.

Xem [mã ký và xác minh JWT](src/main/java/vn/edu/jwt/JwtService.java), [xử lý vòng đời phiên](src/main/java/vn/edu/jwt/AuthService.java) và [schema MySQL](src/main/resources/db/migration/V1__users_and_token_sessions.sql).

## Khởi chạy

**Môi trường** Java 21, Maven, MySQL 8.4 và OpenSSL. Kịch bản kiểm chứng dùng thêm Bash, curl và jq.

Trong MySQL, tài khoản quản trị chạy các lệnh sau để tạo schema và cấp quyền cho ứng dụng. Thay `REPLACE_WITH_YOUR_PASSWORD` bằng mật khẩu riêng của tài khoản `jwt_app`.

```sql
CREATE DATABASE jwt_demo;
CREATE USER 'jwt_app'@'127.0.0.1' IDENTIFIED BY 'REPLACE_WITH_YOUR_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES
    ON jwt_demo.* TO 'jwt_app'@'127.0.0.1';
```

Từ thư mục gốc của dự án, cấu hình kết nối và khởi động ứng dụng. Nhập mật khẩu của `jwt_app` khi Bash yêu cầu.

```bash
export DB_URL=jdbc:mysql://127.0.0.1:3306/jwt_demo
export DB_USERNAME=jwt_app
read -rsp 'Mật khẩu MySQL của jwt_app: ' DB_PASSWORD
export DB_PASSWORD
printf '\n'
export JWT_KEY_BASE64="$(openssl rand -base64 32)"
export APP_COOKIE_SECURE=false
mvn spring-boot:run
```

Flyway chạy migration khi ứng dụng khởi động. Giao diện đăng nhập ở [http://127.0.0.1:8005/login](http://127.0.0.1:8005/login). Tài khoản được tạo qua API đăng ký. Cấu hình cookie trong ví dụ dùng HTTP trên localhost. Khi phục vụ qua HTTPS, dùng giá trị mặc định `APP_COOKIE_SECURE=true`. Giữ cùng khóa `JWT_KEY_BASE64` giữa các lần khởi động nếu cần xác minh lại JWT đã cấp.

## API

| Phương thức và đường dẫn | Chức năng |
|---|---|
| `GET /auth/csrf` | Cấp cookie CSRF và trả `headerName`, `token` để sử dụng trong các yêu cầu POST. |
| `POST /auth/signup` | Tạo người dùng từ `fullName`, `email`, `password`. Trả `201`. |
| `POST /auth/login` | Xác thực email và mật khẩu. Trả `200` cùng access token và cookie refresh. |
| `GET /users/me` | Trả hồ sơ của người dùng hiện tại. |
| `GET /users` | Trả danh sách người dùng đã đăng ký. |
| `POST /auth/refresh` | Dùng cookie refresh hiện hành để cấp cặp token mới. Trả `200`. |
| `POST /auth/logout` | Thu hồi phiên tương ứng với cookie refresh. Trả `204`. |

Các API `/users` và `/users/me` nhận access token qua header `Authorization: Bearer <token>`. Khi dùng Postman, giữ cookie jar và gửi kèm header CSRF lấy từ `GET /auth/csrf` cho các yêu cầu POST.

## Kịch bản kiểm chứng

Chạy khối Bash dưới đây khi ứng dụng đang hoạt động. Mỗi lượt chạy tạo một tài khoản kiểm chứng riêng. Kết quả mong đợi là hồ sơ hợp lệ, refresh token cũ trả `401`, logout trả `204`, rồi cả hai token của phiên đã thu hồi trả `401`.

```bash
(
  set -eu
  BASE=http://127.0.0.1:8005
  JAR=$(mktemp)
  OLD_JAR=$(mktemp)
  trap 'rm -f "$JAR" "$OLD_JAR"' EXIT
  EMAIL="jwt-check-$(date +%s)-$RANDOM@example.test"
  PASSWORD='Demo-password-42'

  csrf() {
    local payload
    payload=$(curl -fsS -b "$JAR" -c "$JAR" "$BASE/auth/csrf") || return
    jq -er '.headerName + ": " + .token' <<< "$payload"
  }

  SIGNUP=$(jq -cn --arg email "$EMAIL" --arg password "$PASSWORD" \
    '{fullName: "Tài khoản kiểm chứng", email: $email, password: $password}')
  curl -fsS -b "$JAR" -c "$JAR" -H "$(csrf)" -H 'Content-Type: application/json' \
    -d "$SIGNUP" "$BASE/auth/signup" | jq .

  LOGIN=$(jq -cn --arg email "$EMAIL" --arg password "$PASSWORD" \
    '{email: $email, password: $password}')
  RESPONSE=$(curl -fsS -b "$JAR" -c "$JAR" -H "$(csrf)" -H 'Content-Type: application/json' \
    -d "$LOGIN" "$BASE/auth/login")
  AT=$(jq -er .token <<< "$RESPONSE")
  curl -fsS -H "Authorization: Bearer $AT" "$BASE/users/me" | jq .
  curl -fsS -H "Authorization: Bearer $AT" "$BASE/users" | jq --arg email "$EMAIL" '.[] | select(.email == $email)'

  CSRF=$(csrf)
  cp "$JAR" "$OLD_JAR"
  REFRESHED=$(curl -fsS -b "$JAR" -c "$JAR" -H "$CSRF" -X POST "$BASE/auth/refresh")
  NEW_AT=$(jq -er .token <<< "$REFRESHED")
  curl -fsS -H "Authorization: Bearer $NEW_AT" "$BASE/users/me" | jq .
  STATUS=$(curl -sS -o /dev/null -w '%{http_code}' -b "$OLD_JAR" -H "$CSRF" -X POST "$BASE/auth/refresh")
  printf 'Refresh token cũ → %s\n' "$STATUS"
  test "$STATUS" = 401

  CSRF=$(csrf)
  cp "$JAR" "$OLD_JAR"
  STATUS=$(curl -sS -o /dev/null -w '%{http_code}' -b "$JAR" -c "$JAR" -H "$CSRF" -X POST "$BASE/auth/logout")
  printf 'Thu hồi phiên → %s\n' "$STATUS"
  test "$STATUS" = 204

  STATUS=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $NEW_AT" "$BASE/users/me")
  printf 'Access token sau khi thu hồi → %s\n' "$STATUS"
  test "$STATUS" = 401
  STATUS=$(curl -sS -o /dev/null -w '%{http_code}' -b "$OLD_JAR" -H "$CSRF" -X POST "$BASE/auth/refresh")
  printf 'Refresh token sau khi thu hồi → %s\n' "$STATUS"
  test "$STATUS" = 401
  printf 'Tài khoản kiểm chứng trên giao diện %s\n' "$EMAIL"
)
```

Để kiểm tra giao diện, đăng nhập tại `/login` bằng email in ở cuối kịch bản và mật khẩu mẫu `Demo-password-42`. Trang `/user/profile` hiển thị hồ sơ qua AJAX. Nút **Đăng xuất** gọi API thu hồi phiên rồi chuyển về trang đăng nhập.

## Kiểm thử tự động

```bash
mvn test
```

Kiểm thử tích hợp dùng schema MySQL riêng `jwt_demo_test`. Tạo schema này và cấp cho tài khoản kiểm thử các quyền như với `jwt_demo`. Cấu hình `DB_USERNAME` và `DB_PASSWORD` cho tài khoản đó trước khi chạy:

```bash
export TEST_DB_URL=jdbc:mysql://127.0.0.1:3306/jwt_demo_test
mvn verify -Pmysql-it
```

Bộ kiểm thử kiểm tra đăng ký, xác thực JWT, refresh đồng thời, token hết hạn và thu hồi phiên. Xem [kiểm thử JWT](src/test/java/vn/edu/jwt/JwtServiceTest.java) và [kiểm thử tích hợp MySQL](src/test/java/vn/edu/jwt/TokenLifecycleIT.java).
