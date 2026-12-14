package vn.edu.jwt;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.time.Clock;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.*;
import org.springframework.http.*;
import org.springframework.security.authentication.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.*;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.web.filter.OncePerRequestFilter;

@Configuration
class SecurityConfig {
    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    SecurityFilterChain security(HttpSecurity http, JwtService jwt, TokenSessionRepository sessions, Clock clock,
            ObjectMapper mapper, @Value("${app.cookie-secure}") boolean secureCookies) throws Exception {
        AuthenticationEntryPoint unauthorized = (request, response, error) -> {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
            writeError(response, mapper, HttpStatus.UNAUTHORIZED, "Cần access token hợp lệ");
        };
        var csrf = new CookieCsrfTokenRepository();
        csrf.setCookieCustomizer(cookie -> cookie.httpOnly(true).sameSite("Strict").secure(secureCookies).path("/"));

        return http.sessionManagement(config -> config.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .logout(config -> config.disable())
                .csrf(config -> config.csrfTokenRepository(csrf))
                .authorizeHttpRequests(config -> config
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(HttpMethod.GET, "/", "/login", "/user/profile", "/auth/csrf", "/app.js", "/style.css").permitAll()
                        .requestMatchers(HttpMethod.POST, "/auth/signup", "/auth/login", "/auth/refresh", "/auth/logout").permitAll()
                        .anyRequest().authenticated())
                .exceptionHandling(config -> config.authenticationEntryPoint(unauthorized)
                        .accessDeniedHandler((request, response, error) ->
                                writeError(response, mapper, HttpStatus.FORBIDDEN, "Yêu cầu bị từ chối")))
                .addFilterBefore(new AccessFilter(jwt, sessions, clock, unauthorized), BasicAuthenticationFilter.class)
                .build();
    }

    private void writeError(HttpServletResponse response, ObjectMapper mapper, HttpStatus status, String detail)
            throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        mapper.writeValue(response.getOutputStream(), ProblemDetail.forStatusAndDetail(status, detail));
    }

    private static class AccessFilter extends OncePerRequestFilter {
        private final JwtService jwt;
        private final TokenSessionRepository sessions;
        private final Clock clock;
        private final AuthenticationEntryPoint unauthorized;

        AccessFilter(JwtService jwt, TokenSessionRepository sessions, Clock clock, AuthenticationEntryPoint unauthorized) {
            this.jwt = jwt;
            this.sessions = sessions;
            this.clock = clock;
            this.unauthorized = unauthorized;
        }

        @Override
        protected boolean shouldNotFilter(HttpServletRequest request) {
            String path = request.getServletPath();
            return !path.equals("/users") && !path.startsWith("/users/");
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String header = request.getHeader(HttpHeaders.AUTHORIZATION);
            if (header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)) {
                try {
                    JwtService.Identity identity = jwt.verify(header.substring(7));
                    if (!sessions.existsByIdAndUserIdAndRevokedAtIsNullAndExpiresAtAfter(
                            identity.sessionId(), identity.userId(), clock.instant())) {
                        throw new BadCredentialsException("Inactive token session");
                    }
                    var context = SecurityContextHolder.createEmptyContext();
                    context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(identity.userId(), null, List.of()));
                    SecurityContextHolder.setContext(context);
                } catch (BadCredentialsException e) {
                    unauthorized.commence(request, response, e);
                    return;
                }
            }
            chain.doFilter(request, response);
        }
    }
}
