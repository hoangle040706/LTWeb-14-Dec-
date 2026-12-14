package vn.edu.jwt;

import jakarta.persistence.*;
import java.time.Instant;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "token_sessions")
class TokenSession {
    @Id @JdbcTypeCode(SqlTypes.CHAR) @Column(length = 36)
    String id;
    @Column(nullable = false)
    Long userId;
    @JdbcTypeCode(SqlTypes.CHAR) @Column(nullable = false, length = 64)
    String refreshTokenHash;
    @Column(nullable = false)
    Instant createdAt;
    @Column(nullable = false)
    Instant expiresAt;
    Instant revokedAt;

    protected TokenSession() {}

    TokenSession(String id, Long userId, String refreshTokenHash, Instant now, Instant expiresAt) {
        this.id = id;
        this.userId = userId;
        this.refreshTokenHash = refreshTokenHash;
        this.createdAt = now;
        this.expiresAt = expiresAt;
    }
}
