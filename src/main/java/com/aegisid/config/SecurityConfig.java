package com.aegisid.config;

import com.aegisid.audit.AuditLogger;
import com.aegisid.ratelimit.RateLimitFilter;
import com.aegisid.ratelimit.RedisRateLimiter;
import com.aegisid.security.AuditingAccessDeniedHandler;
import com.aegisid.security.AuditingAuthenticationEntryPoint;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Filter order for every request:
 * <ol>
 *   <li>pre-auth rate limit (per IP; strict on /api/auth/**) - cheap, runs before any crypto</li>
 *   <li>JWT authentication (signature, exp, iss, aud, denylist)</li>
 *   <li>post-auth rate limit (per user)</li>
 *   <li>URL rules here, then {@code @PreAuthorize} ownership checks on each method</li>
 *   <li>Bean Validation on request DTOs inside the controller</li>
 * </ol>
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    SecurityFilterChain api(HttpSecurity http,
                            RedisRateLimiter limiter,
                            AegisProperties.RateLimit limits,
                            AuditLogger audit) throws Exception {

        // Created here rather than as @Beans so Spring Boot does not also register them as servlet filters.
        RateLimitFilter preAuth = new RateLimitFilter(RateLimitFilter.Stage.PRE_AUTH, limiter, limits, audit);
        RateLimitFilter postAuth = new RateLimitFilter(RateLimitFilter.Stage.POST_AUTH, limiter, limits, audit);
        AuditingAuthenticationEntryPoint entryPoint = new AuditingAuthenticationEntryPoint(audit);
        AuditingAccessDeniedHandler deniedHandler = new AuditingAccessDeniedHandler(audit);

        http
            // Stateless API using bearer tokens, no cookies, so CSRF protection is not applicable.
            .csrf(AbstractHttpConfigurer::disable)
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers(HttpMethod.POST, "/api/auth/register", "/api/auth/login", "/api/auth/refresh").permitAll()
                .requestMatchers(HttpMethod.GET, "/.well-known/jwks.json").permitAll()
                // Management port (8081) is never published outside the private network.
                .requestMatchers("/actuator/**").permitAll()
                .requestMatchers("/error").permitAll()
                .requestMatchers("/api/admin/**").hasRole("IAM_ADMIN")
                .anyRequest().authenticated())
            .oauth2ResourceServer(oauth -> oauth
                .jwt(jwt -> jwt.jwtAuthenticationConverter(rolesFromJwt()))
                .authenticationEntryPoint(entryPoint)
                .accessDeniedHandler(deniedHandler))
            .exceptionHandling(e -> e
                .authenticationEntryPoint(entryPoint)
                .accessDeniedHandler(deniedHandler))
            .headers(h -> h
                .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'none'; frame-ancestors 'none'"))
                .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31_536_000)))
            .addFilterBefore(preAuth, BearerTokenAuthenticationFilter.class)
            .addFilterAfter(postAuth, BearerTokenAuthenticationFilter.class);

        return http.build();
    }

    /** Maps the {@code roles} claim (e.g. ["IAM_ADMIN"]) to authorities (ROLE_IAM_ADMIN). */
    private JwtAuthenticationConverter rolesFromJwt() {
        JwtGrantedAuthoritiesConverter authorities = new JwtGrantedAuthoritiesConverter();
        authorities.setAuthoritiesClaimName("roles");
        authorities.setAuthorityPrefix("ROLE_");
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(authorities);
        return converter;
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }
}
