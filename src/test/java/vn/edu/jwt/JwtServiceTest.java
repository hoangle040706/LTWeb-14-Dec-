package vn.edu.jwt;

import static org.assertj.core.api.Assertions.*;

import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;

class JwtServiceTest {
    private final Instant now = Instant.parse("2026-12-14T00:00:00Z");
    private final String key = Base64.getEncoder().encodeToString(new byte[32]);

    @Test
    void verifiesIdentityAndRejectsBadSignatureAndExpiry() {
        var service = new JwtService(key, Clock.fixed(now, ZoneOffset.UTC));
        var session = new TokenSession(UUID.randomUUID().toString(), 7L, "", now, now.plus(Duration.ofDays(7)));
        var token = service.issue(session, now);

        assertThat(token.expiresIn()).isEqualTo(900_000);
        assertThat(service.verify(token.token())).isEqualTo(new JwtService.Identity(7L, session.id));
        byte[] other = new byte[32];
        Arrays.fill(other, (byte) 1);
        var otherSigner = new JwtService(Base64.getEncoder().encodeToString(other), Clock.fixed(now, ZoneOffset.UTC));
        assertThatThrownBy(() -> otherSigner.verify(token.token())).isInstanceOf(BadCredentialsException.class);
        var later = new JwtService(key, Clock.fixed(now.plusSeconds(900), ZoneOffset.UTC));
        assertThatThrownBy(() -> later.verify(token.token())).isInstanceOf(BadCredentialsException.class);
        assertThatThrownBy(() -> service.verify("invalid")).isInstanceOf(BadCredentialsException.class);
    }
}
