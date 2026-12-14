package vn.edu.jwt;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import java.time.*;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;

@Service
class JwtService {
    private static final String ISSUER = "jwt-demo";
    private static final String AUDIENCE = "jwt-demo-api";
    private static final Duration ACCESS_LIFETIME = Duration.ofMinutes(15);
    private final byte[] key;
    private final Clock clock;

    JwtService(@Value("${app.jwt-key}") String encodedKey, Clock clock) {
        key = Base64.getDecoder().decode(encodedKey);
        if (key.length != 32) {
            throw new IllegalArgumentException("JWT_KEY_BASE64 must encode 32 bytes");
        }
        this.clock = clock;
    }

    AccessToken issue(TokenSession session, Instant now) {
        Instant latest = now.plus(ACCESS_LIFETIME);
        Instant expiresAt = Instant.ofEpochSecond(Math.min(latest.getEpochSecond(), session.expiresAt.getEpochSecond()));
        var claims = new JWTClaimsSet.Builder()
                .subject(session.userId.toString()).claim("sid", session.id)
                .issuer(ISSUER).audience(AUDIENCE).jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now)).expirationTime(Date.from(expiresAt)).build();
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(), claims);
        try {
            jwt.sign(new MACSigner(key));
            return new AccessToken(jwt.serialize(), Duration.between(now, expiresAt).toMillis());
        } catch (JOSEException e) {
            throw new IllegalStateException("Cannot sign the access token", e);
        }
    }

    Identity verify(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm())
                    || !JOSEObjectType.JWT.equals(jwt.getHeader().getType())
                    || !jwt.verify(new MACVerifier(key))) {
                throw invalidToken();
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            Instant now = clock.instant();
            if (!ISSUER.equals(claims.getIssuer()) || !claims.getAudience().contains(AUDIENCE)
                    || claims.getExpirationTime() == null || !claims.getExpirationTime().toInstant().isAfter(now)
                    || claims.getIssueTime() == null || claims.getIssueTime().toInstant().isAfter(now)
                    || claims.getJWTID() == null || claims.getSubject() == null || claims.getStringClaim("sid") == null) {
                throw invalidToken();
            }
            long userId = Long.parseLong(claims.getSubject());
            String sessionId = UUID.fromString(claims.getStringClaim("sid")).toString();
            return new Identity(userId, sessionId);
        } catch (JOSEException | ParseException | IllegalArgumentException e) {
            throw invalidToken();
        }
    }

    private BadCredentialsException invalidToken() {
        return new BadCredentialsException("Invalid access token");
    }

    record AccessToken(String token, long expiresIn) {}
    record Identity(long userId, String sessionId) {}
}
