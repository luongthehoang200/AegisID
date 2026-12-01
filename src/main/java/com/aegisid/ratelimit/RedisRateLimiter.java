package com.aegisid.ratelimit;

import java.util.List;

import com.aegisid.config.AegisProperties;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Component;

/**
 * Distributed token bucket: one atomic Lua script per check, so N app instances share one limit
 * (an in-memory limiter would silently allow N times the configured rate).
 */
@Component
public class RedisRateLimiter {

    public record Decision(boolean allowed, long retryAfterSeconds) {
    }

    @SuppressWarnings("rawtypes")
    private final RedisScript<List> script =
            RedisScript.of(new ClassPathResource("ratelimit/token_bucket.lua"), List.class);

    private final StringRedisTemplate redis;

    public RedisRateLimiter(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /** @throws org.springframework.dao.DataAccessException when Redis is unavailable; callers choose fail-open or fail-closed. */
    @SuppressWarnings("unchecked")
    public Decision tryConsume(String key, AegisProperties.RateLimit.Limit limit) {
        List<Long> result = redis.execute(script, List.of(key),
                String.valueOf(limit.capacity()), String.valueOf(limit.refillPerSecond()));
        if (result == null || result.size() < 2) {
            throw new IllegalStateException("Unexpected rate-limit script result");
        }
        return new Decision(result.get(0) == 1L, result.get(1));
    }
}
