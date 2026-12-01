package com.aegisid.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * Revoked access-token IDs (jti), kept in Redis only until the token would have expired anyway.
 *
 * <p>Tradeoff: if Redis is unreachable, lookups fail OPEN (token accepted) so an outage does not log
 * out every user. The exposure is bounded by the 15-minute access-token TTL, and the failure is
 * counted in {@code aegis.denylist.errors} so it alerts.
 */
@Component
public class TokenDenylist {

    private static final Logger log = LoggerFactory.getLogger(TokenDenylist.class);
    private static final String PREFIX = "denylist:jti:";

    private final StringRedisTemplate redis;
    private final MeterRegistry meters;
    private final Clock clock;

    public TokenDenylist(StringRedisTemplate redis, MeterRegistry meters, Clock clock) {
        this.redis = redis;
        this.meters = meters;
        this.clock = clock;
    }

    public void revoke(String jti, Instant expiresAt) {
        if (jti == null || expiresAt == null) {
            return;
        }
        Duration ttl = Duration.between(clock.instant(), expiresAt);
        if (ttl.isNegative() || ttl.isZero()) {
            return;
        }
        redis.opsForValue().set(PREFIX + jti, "1", ttl);
    }

    public boolean isRevoked(String jti) {
        if (jti == null) {
            return true; // we always issue a jti; a token without one did not come from us
        }
        try {
            return Boolean.TRUE.equals(redis.hasKey(PREFIX + jti));
        } catch (DataAccessException e) {
            meters.counter("aegis.denylist.errors").increment();
            log.error("Denylist lookup failed; accepting token (fail-open)", e);
            return false;
        }
    }
}
