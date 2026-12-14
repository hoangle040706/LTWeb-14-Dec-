package vn.edu.jwt;

import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

interface TokenSessionRepository extends JpaRepository<TokenSession, String> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select s from TokenSession s where s.id = :id")
    Optional<TokenSession> lockById(String id);

    boolean existsByIdAndUserIdAndRevokedAtIsNullAndExpiresAtAfter(String id, Long userId, Instant now);
}
