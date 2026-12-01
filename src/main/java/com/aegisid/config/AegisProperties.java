package com.aegisid.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Typed configuration for everything under {@code aegis.*}. */
public final class AegisProperties {

    private AegisProperties() {
    }

    @ConfigurationProperties("aegis.jwt")
    public record Jwt(
            String issuer,
            String audience,
            Duration accessTokenTtl,
            Duration refreshTokenTtl,
            String privateKeyLocation,
            String publicKeyLocation) {
    }

    @ConfigurationProperties("aegis.rate-limit")
    public record RateLimit(Limit ip, Limit auth, Limit user) {

        public record Limit(long capacity, double refillPerSecond) {
        }
    }

    @ConfigurationProperties("aegis.bootstrap-admin")
    public record BootstrapAdmin(String email, String password) {
    }
}
