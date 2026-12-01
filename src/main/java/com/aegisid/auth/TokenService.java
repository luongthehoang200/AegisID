package com.aegisid.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import com.aegisid.config.AegisProperties;
import com.aegisid.user.UserAccount;
import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

/**
 * Access token: RS256 JWT, 15 min, minimal claims (sub = user id, roles, jti). No email or name in it:
 * JWTs are signed, not encrypted, so anything inside is readable by whoever holds it.
 *
 * <p>Refresh token: 256 random bits, opaque. Only its SHA-256 hash is stored, so a database leak
 * does not leak usable tokens.
 */
@Service
public class TokenService {

    public record AccessToken(String value, Instant expiresAt) {
    }

    private final SecureRandom random = new SecureRandom();
    private final JwtEncoder encoder;
    private final RSAKey signingKey;
    private final AegisProperties.Jwt props;
    private final Clock clock;

    public TokenService(JwtEncoder encoder, RSAKey signingKey, AegisProperties.Jwt props, Clock clock) {
        this.encoder = encoder;
        this.signingKey = signingKey;
        this.props = props;
        this.clock = clock;
    }

    public AccessToken issueAccessToken(UserAccount user) {
        Instant now = clock.instant();
        Instant expiresAt = now.plus(props.accessTokenTtl());
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(props.issuer())
                .audience(List.of(props.audience()))
                .subject(user.getId().toString())
                .issuedAt(now)
                .notBefore(now)
                .expiresAt(expiresAt)
                .id(UUID.randomUUID().toString())
                .claim("roles", List.of(user.getRole().name()))
                .build();
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(signingKey.getKeyID()).build();
        String value = encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        return new AccessToken(value, expiresAt);
    }

    public String newRefreshTokenValue() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String hash(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(rawToken.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
