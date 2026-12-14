package vn.edu.jwt;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
class AuthService {
    private static final Duration SESSION_LIFETIME = Duration.ofDays(7);
    private final UserRepository users;
    private final TokenSessionRepository sessions;
    private final PasswordEncoder encoder;
    private final JwtService jwt;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final String dummyPasswordHash;

    AuthService(UserRepository users, TokenSessionRepository sessions, PasswordEncoder encoder, JwtService jwt, Clock clock) {
        this.users = users;
        this.sessions = sessions;
        this.encoder = encoder;
        this.jwt = jwt;
        this.clock = clock;
        dummyPasswordHash = encoder.encode(UUID.randomUUID().toString());
    }

    UserAccount signup(String fullName, String email, String password) {
        if (password.getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Mật khẩu tối đa 72 byte UTF-8");
        }
        return users.saveAndFlush(new UserAccount(fullName.strip(), normalize(email), encoder.encode(password), clock.instant()));
    }

    @Transactional
    public IssuedTokens login(String email, String password) {
        Optional<UserAccount> user = users.findByEmail(normalize(email));
        String hash = user.map(account -> account.passwordHash).orElse(dummyPasswordHash);
        if (password.getBytes(StandardCharsets.UTF_8).length > 72 || !encoder.matches(password, hash) || user.isEmpty()) {
            throw new BadCredentialsException("Email hoặc mật khẩu không hợp lệ");
        }
        String id = UUID.randomUUID().toString();
        String refresh = newRefreshToken(id);
        Instant now = clock.instant();
        TokenSession session = sessions.save(new TokenSession(id, user.orElseThrow().id, digest(refresh), now, now.plus(SESSION_LIFETIME)));
        return new IssuedTokens(jwt.issue(session, now), refresh, Duration.between(now, session.expiresAt));
    }

    @Transactional
    public IssuedTokens refresh(String refresh) {
        TokenSession session = lockSession(refresh);
        Instant now = clock.instant();
        if (session.revokedAt != null || session.expiresAt.getEpochSecond() <= now.getEpochSecond()) {
            throw invalidRefresh();
        }
        String replacement = newRefreshToken(session.id);
        session.refreshTokenHash = digest(replacement);
        return new IssuedTokens(jwt.issue(session, now), replacement, Duration.between(now, session.expiresAt));
    }

    @Transactional
    public void logout(String refresh) {
        TokenSession session = lockSession(refresh);
        if (session.revokedAt == null) {
            session.revokedAt = clock.instant();
        }
    }

    private TokenSession lockSession(String refresh) {
        if (refresh == null || refresh.length() != 80 || refresh.charAt(36) != '.') {
            throw invalidRefresh();
        }
        String id = refresh.substring(0, 36);
        TokenSession session = sessions.lockById(id).orElseThrow(this::invalidRefresh);
        if (!MessageDigest.isEqual(session.refreshTokenHash.getBytes(StandardCharsets.US_ASCII),
                digest(refresh).getBytes(StandardCharsets.US_ASCII))) {
            throw invalidRefresh();
        }
        return session;
    }

    private String newRefreshToken(String id) {
        byte[] secret = new byte[32];
        random.nextBytes(secret);
        return id + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
    }

    private String digest(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private String normalize(String email) {
        return email.strip().toLowerCase(Locale.ROOT);
    }

    private BadCredentialsException invalidRefresh() {
        return new BadCredentialsException("Refresh token không hợp lệ");
    }

    record IssuedTokens(JwtService.AccessToken access, String refresh, Duration cookieLifetime) {}
}
