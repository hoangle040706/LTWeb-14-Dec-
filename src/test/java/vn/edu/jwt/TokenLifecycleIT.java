package vn.edu.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.*;
import java.net.URI;
import java.net.http.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.*;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "app.cookie-secure=false")
class TokenLifecycleIT {
    private static final AtomicReference<Instant> NOW = new AtomicReference<>(Instant.now());

    @TestConfiguration
    static class TestClock {
        @Bean @Primary
        Clock mutableClock() {
            return new Clock() {
                @Override public ZoneId getZone() { return ZoneOffset.UTC; }
                @Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant(), zone); }
                @Override public Instant instant() { return NOW.get(); }
            };
        }
    }

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        String url = System.getenv("TEST_DB_URL");
        if (url == null || !url.matches("jdbc:mysql://[^/]+/jwt_demo_test(?:\\?.*)?")) {
            throw new IllegalStateException("TEST_DB_URL must target jwt_demo_test");
        }
        registry.add("spring.datasource.url", () -> url);
        registry.add("app.jwt-key", () -> Base64.getEncoder().encodeToString(new byte[32]));
    }

    @LocalServerPort int port;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate jdbc;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Test
    void registrationLoginRotationAndRevocationPersistInMySql() throws Exception {
        String email = UUID.randomUUID() + "@example.test";
        String password = "Demo-password-42";
        String signup = json.writeValueAsString(Map.of("fullName", "Nguyễn Văn A", "email", email, "password", password));
        String login = json.writeValueAsString(Map.of("email", email, "password", password));
        try {
            assertThat(post("/auth/signup", "{}", null).statusCode()).isEqualTo(400);
            var created = post("/auth/signup", signup, null);
            assertThat(created.statusCode()).isEqualTo(201);
            assertThat(json.readTree(created.body()).has("passwordHash")).isFalse();
            assertThat(post("/auth/signup", signup, null).statusCode()).isEqualTo(409);
            assertThat(jdbc.queryForObject("select password_hash from users where email = ?", String.class, email))
                    .startsWith("$2").isNotEqualTo(password);
            assertThat(post("/auth/login", login.replace(password, "Wrong-password"), null).statusCode()).isEqualTo(401);
            assertThat(get("/users/me", null).statusCode()).isEqualTo(401);
            assertThat(get("/users/me", "invalid").statusCode()).isEqualTo(401);

            var first = post("/auth/login", login, null);
            var second = post("/auth/login", login, null);
            assertThat(first.statusCode()).isEqualTo(200);
            assertThat(second.statusCode()).isEqualTo(200);
            assertThat(first.headers().firstValue("Set-Cookie").orElseThrow()).contains("HttpOnly", "SameSite=Strict", "Path=/auth");
            String refresh = cookie(first);
            String session = refresh.substring("refresh_token=".length(), "refresh_token=".length() + 36);
            String before = jdbc.queryForObject("select refresh_token_hash from token_sessions where id = ?", String.class, session);
            assertThat(before).hasSize(64).isNotEqualTo(refresh);
            assertThat(json.readTree(get("/users/me", token(first)).body()).get("email").asText()).isEqualTo(email);
            assertThat(get("/users", token(first)).statusCode()).isEqualTo(200);
            assertThat(http.send(request("/auth/refresh").header("Cookie", refresh).POST(HttpRequest.BodyPublishers.noBody())
                    .build(), HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(403);

            var refreshRequest = authPostRequest("/auth/refresh", null, refresh);
            var attemptA = http.sendAsync(refreshRequest, HttpResponse.BodyHandlers.ofString());
            var attemptB = http.sendAsync(refreshRequest, HttpResponse.BodyHandlers.ofString());
            CompletableFuture.allOf(attemptA, attemptB).join();
            assertThat(List.of(attemptA.join().statusCode(), attemptB.join().statusCode())).containsExactlyInAnyOrder(200, 401);
            var rotated = attemptA.join().statusCode() == 200 ? attemptA.join() : attemptB.join();
            assertThat(token(rotated)).isNotEqualTo(token(first));
            assertThat(jdbc.queryForObject("select refresh_token_hash from token_sessions where id = ?", String.class, session))
                    .isNotEqualTo(before);
            assertThat(post("/auth/refresh", null, refresh).statusCode()).isEqualTo(401);
            assertThat(get("/users/me", token(rotated)).statusCode()).isEqualTo(200);

            String currentRefresh = cookie(rotated);
            var logout = post("/auth/logout", null, currentRefresh);
            assertThat(logout.statusCode()).isEqualTo(204);
            assertThat(logout.headers().firstValue("Set-Cookie").orElseThrow()).contains("Max-Age=0");
            assertThat(post("/auth/logout", null, currentRefresh).statusCode()).isEqualTo(204);
            assertThat(jdbc.queryForObject("select revoked_at is not null from token_sessions where id = ?", Boolean.class, session)).isTrue();
            assertThat(get("/users/me", token(first)).statusCode()).isEqualTo(401);
            assertThat(get("/users/me", token(rotated)).statusCode()).isEqualTo(401);
            assertThat(post("/auth/refresh", null, currentRefresh).statusCode()).isEqualTo(401);
            assertThat(get("/users/me", token(second)).statusCode()).isEqualTo(200);
            NOW.updateAndGet(now -> now.plus(Duration.ofMinutes(16)));
            assertThat(get("/users/me", token(second)).statusCode()).isEqualTo(401);
            var afterExpiry = post("/auth/refresh", null, cookie(second));
            assertThat(afterExpiry.statusCode()).isEqualTo(200);
            assertThat(get("/users/me", token(afterExpiry)).statusCode()).isEqualTo(200);
            NOW.updateAndGet(now -> now.plus(Duration.ofDays(7)));
            assertThat(post("/auth/refresh", null, cookie(afterExpiry)).statusCode()).isEqualTo(401);
        } finally {
            jdbc.update("delete from token_sessions where user_id in (select id from users where email = ?)", email);
            jdbc.update("delete from users where email = ?", email);
        }
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        var builder = request(path);
        if (token != null) builder.header("Authorization", "Bearer " + token);
        return http.send(builder.GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, String body, String cookie) throws Exception {
        return http.send(authPostRequest(path, body, cookie), HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest authPostRequest(String path, String body, String refreshCookie) throws Exception {
        var csrf = get("/auth/csrf", null);
        JsonNode payload = json.readTree(csrf.body());
        var builder = request(path).header(payload.get("headerName").asText(), payload.get("token").asText())
                .header("Cookie", cookie(csrf) + (refreshCookie == null ? "" : "; " + refreshCookie));
        if (body != null) builder.header("Content-Type", "application/json");
        return builder.POST(body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body)).build();
    }

    private String cookie(HttpResponse<String> response) {
        return response.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0];
    }

    private String token(HttpResponse<String> response) throws Exception {
        return json.readTree(response.body()).get("token").asText();
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(10));
    }
}
