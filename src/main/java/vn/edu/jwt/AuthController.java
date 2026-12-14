package vn.edu.jwt;

import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.time.Duration;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.*;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/auth")
class AuthController {
    private static final String REFRESH_COOKIE = "refresh_token";
    private final AuthService auth;
    private final boolean secureCookies;

    AuthController(AuthService auth, @Value("${app.cookie-secure}") boolean secureCookies) {
        this.auth = auth;
        this.secureCookies = secureCookies;
    }

    @GetMapping("/csrf")
    ResponseEntity<CsrfToken> csrf(CsrfToken token) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(token);
    }

    @PostMapping("/signup")
    @ResponseStatus(HttpStatus.CREATED)
    UserController.UserView signup(@Valid @RequestBody Signup request) {
        try {
            return UserController.UserView.from(auth.signup(request.fullName(), request.email(), request.password()));
        } catch (DataIntegrityViolationException e) {
            if (e.getCause() instanceof ConstraintViolationException violation
                    && violation.getConstraintName() != null && violation.getConstraintName().contains("uq_users_email")) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Email đã được đăng ký");
            }
            throw e;
        }
    }

    @PostMapping("/login")
    ResponseEntity<JwtService.AccessToken> login(@Valid @RequestBody Login request) {
        return tokenResponse(auth.login(request.email(), request.password()));
    }

    @PostMapping("/refresh")
    ResponseEntity<JwtService.AccessToken> refresh(@CookieValue(name = REFRESH_COOKIE, required = false) String refresh) {
        return tokenResponse(auth.refresh(refresh));
    }

    @PostMapping("/logout")
    ResponseEntity<Void> logout(@CookieValue(name = REFRESH_COOKIE, required = false) String refresh) {
        auth.logout(refresh);
        return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, cookie("", Duration.ZERO)).build();
    }

    @ExceptionHandler(BadCredentialsException.class)
    ProblemDetail invalidCredentials(BadCredentialsException e) {
        return ProblemDetail.forStatusAndDetail(HttpStatus.UNAUTHORIZED, e.getMessage());
    }

    private ResponseEntity<JwtService.AccessToken> tokenResponse(AuthService.IssuedTokens tokens) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, cookie(tokens.refresh(), tokens.cookieLifetime())).body(tokens.access());
    }

    private String cookie(String value, Duration lifetime) {
        return ResponseCookie.from(REFRESH_COOKIE, value).httpOnly(true).secure(secureCookies)
                .sameSite("Strict").path("/auth").maxAge(lifetime).build().toString();
    }

    record Signup(@NotBlank @Size(max = 100) String fullName, @NotBlank @Email @Size(max = 254) String email,
                  @NotBlank @Size(min = 6, max = 72) String password) {
        Signup {
            email = email == null ? null : email.strip();
        }
    }

    record Login(@NotBlank @Email @Size(max = 254) String email, @NotBlank @Size(max = 72) String password) {
        Login {
            email = email == null ? null : email.strip();
        }
    }
}
