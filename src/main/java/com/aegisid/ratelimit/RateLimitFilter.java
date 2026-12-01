package com.aegisid.ratelimit;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import com.aegisid.audit.AuditLogger;
import com.aegisid.config.AegisProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Two instances of this filter run per request:
 * <ul>
 *   <li>PRE_AUTH (before JWT parsing): per-IP limit for everything, plus a strict per-IP limit on
 *       /api/auth/** to slow credential stuffing. Runs first so floods cannot burn CPU on RSA verification.</li>
 *   <li>POST_AUTH (after JWT parsing): per-user limit keyed by the verified token subject. Keying by
 *       identity matters because an office NAT can put hundreds of employees behind one IP.</li>
 * </ul>
 * If Redis is down, auth endpoints fail CLOSED (503) and everything else fails OPEN.
 */
public class RateLimitFilter extends OncePerRequestFilter {

    public enum Stage { PRE_AUTH, POST_AUTH }

    private record Check(String key, AegisProperties.RateLimit.Limit limit, boolean failClosed) {
    }

    private static final Logger log = LoggerFactory.getLogger(RateLimitFilter.class);

    private final Stage stage;
    private final RedisRateLimiter limiter;
    private final AegisProperties.RateLimit limits;
    private final AuditLogger audit;

    public RateLimitFilter(Stage stage, RedisRateLimiter limiter, AegisProperties.RateLimit limits, AuditLogger audit) {
        this.stage = stage;
        this.limiter = limiter;
        this.limits = limits;
        this.audit = audit;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return request.getRequestURI().startsWith("/actuator");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {

        for (Check check : checksFor(request)) {
            try {
                RedisRateLimiter.Decision decision = limiter.tryConsume(check.key(), check.limit());
                if (!decision.allowed()) {
                    reject(request, response, decision.retryAfterSeconds(), check.key());
                    return;
                }
            } catch (DataAccessException e) {
                if (check.failClosed()) {
                    log.error("Rate limiter unavailable on a protected endpoint; failing closed", e);
                    writeJson(response, HttpStatus.SERVICE_UNAVAILABLE, "{\"error\":\"temporarily_unavailable\"}");
                    return;
                }
                log.warn("Rate limiter unavailable; failing open for {}", request.getRequestURI());
            }
        }
        chain.doFilter(request, response);
    }

    private List<Check> checksFor(HttpServletRequest request) {
        List<Check> checks = new ArrayList<>(2);
        String ip = request.getRemoteAddr();
        if (stage == Stage.PRE_AUTH) {
            String path = request.getRequestURI();
            if (path.startsWith("/api/auth/") && !path.equals("/api/auth/logout")) {
                checks.add(new Check("rl:auth:" + ip, limits.auth(), true));
            }
            checks.add(new Check("rl:ip:" + ip, limits.ip(), false));
        } else {
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth instanceof JwtAuthenticationToken jwt) {
                checks.add(new Check("rl:user:" + jwt.getName(), limits.user(), false));
            }
        }
        return checks;
    }

    private void reject(HttpServletRequest request, HttpServletResponse response,
                        long retryAfter, String key) throws IOException {
        String bucket = key.substring(0, key.indexOf(':', 3)); // "rl:auth", "rl:ip", "rl:user"
        audit.record("rate_limit", AuditLogger.Outcome.DENIED, null, bucket, request);
        response.setHeader("Retry-After", String.valueOf(Math.max(1, retryAfter)));
        writeJson(response, HttpStatus.TOO_MANY_REQUESTS, "{\"error\":\"too_many_requests\"}");
    }

    private static void writeJson(HttpServletResponse response, HttpStatus status, String body) throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write(body);
    }
}
