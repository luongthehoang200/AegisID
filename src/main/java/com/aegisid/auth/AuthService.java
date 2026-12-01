package com.aegisid.auth;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

import com.aegisid.audit.AuditLogger;
import com.aegisid.audit.AuditLogger.Outcome;
import com.aegisid.auth.AuthDtos.LoginRequest;
import com.aegisid.auth.AuthDtos.RegisterRequest;
import com.aegisid.auth.AuthDtos.TokenResponse;
import com.aegisid.config.AegisProperties;
import com.aegisid.security.TokenDenylist;
import com.aegisid.user.Role;
import com.aegisid.user.UserAccount;
import com.aegisid.user.UserRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

@Service
public class AuthService {

    private final UserRepository users;
    private final RefreshTokenRepository refreshTokens;
    private final TokenService tokens;
    private final TokenDenylist denylist;
    private final PasswordEncoder encoder;
    private final AuditLogger audit;
    private final AegisProperties.Jwt props;
    private final Clock clock;

    /** Hash checked when the email is unknown, so "no such user" takes as long as "wrong password". */
    private final String dummyHash;

    public AuthService(UserRepository users, RefreshTokenRepository refreshTokens, TokenService tokens,
                       TokenDenylist denylist, PasswordEncoder encoder, AuditLogger audit,
                       AegisProperties.Jwt props, Clock clock) {
        this.users = users;
        this.refreshTokens = refreshTokens;
        this.tokens = tokens;
        this.denylist = denylist;
        this.encoder = encoder;
        this.audit = audit;
        this.props = props;
        this.clock = clock;
        this.dummyHash = encoder.encode(UUID.randomUUID().toString());
    }

    /**
     * Always "succeeds" from the caller's point of view, so the endpoint cannot be used to discover
     * which emails have accounts. (A real system would send a verification email either way.)
     * Not @Transactional on purpose: a unique-key race must not poison an outer transaction.
     */
    public void register(RegisterRequest request) {
        String email = request.email().strip().toLowerCase();
        if (users.existsByEmailIgnoreCase(email)) {
            audit.record("register", Outcome.FAILURE, null, "email_exists");
            return;
        }
        try {
            UserAccount user = users.saveAndFlush(new UserAccount(email, request.displayName().strip(),
                    encoder.encode(request.password()), Role.USER, clock.instant()));
            audit.record("register", Outcome.SUCCESS, user.getId().toString(), null);
        } catch (DataIntegrityViolationException raceOnUniqueEmail) {
            audit.record("register", Outcome.FAILURE, null, "email_exists");
        }
    }

    @Transactional
    public TokenResponse login(LoginRequest request) {
        UserAccount user = users.findByEmailIgnoreCase(request.email().strip()).orElse(null);
        if (user == null) {
            encoder.matches(request.password(), dummyHash);
            audit.record("login", Outcome.FAILURE, null, "bad_credentials");
            throw new InvalidCredentialsException();
        }
        if (!encoder.matches(request.password(), user.getPasswordHash())) {
            audit.record("login", Outcome.FAILURE, user.getId().toString(), "bad_credentials");
            throw new InvalidCredentialsException();
        }
        audit.record("login", Outcome.SUCCESS, user.getId().toString(), null);
        return issue(user, UUID.randomUUID());
    }

    /**
     * Refresh-token rotation with reuse detection: each refresh token works once. Presenting a used
     * or revoked one means it was probably stolen, so the whole family (that login session) is revoked.
     * noRollbackFor keeps the revocation committed even though we then throw.
     */
    @Transactional(noRollbackFor = InvalidCredentialsException.class)
    public TokenResponse refresh(String rawRefreshToken) {
        RefreshToken current = refreshTokens.findByTokenHash(TokenService.hash(rawRefreshToken))
                .orElseThrow(() -> {
                    audit.record("refresh", Outcome.FAILURE, null, "unknown_token");
                    return new InvalidCredentialsException();
                });
        String userId = current.getUser().getId().toString();

        if (current.isUsed() || current.isRevoked()) {
            refreshTokens.revokeFamily(current.getFamilyId());
            audit.record("refresh_token_reuse", Outcome.DENIED, userId, "family_revoked");
            throw new InvalidCredentialsException();
        }
        if (current.getExpiresAt().isBefore(clock.instant())) {
            audit.record("refresh", Outcome.FAILURE, userId, "expired");
            throw new InvalidCredentialsException();
        }
        current.markUsed();
        audit.record("refresh", Outcome.SUCCESS, userId, null);
        return issue(current.getUser(), current.getFamilyId());
    }

    /** Kills the current access token immediately (jti denylist) and the refresh-token family. */
    @Transactional
    public void logout(Jwt accessToken, String rawRefreshToken) {
        denylist.revoke(accessToken.getId(), accessToken.getExpiresAt());
        if (StringUtils.hasText(rawRefreshToken)) {
            refreshTokens.findByTokenHash(TokenService.hash(rawRefreshToken))
                    .filter(t -> t.getUser().getId().toString().equals(accessToken.getSubject()))
                    .ifPresent(t -> refreshTokens.revokeFamily(t.getFamilyId()));
        }
        audit.record("logout", Outcome.SUCCESS, accessToken.getSubject(), null);
    }

    private TokenResponse issue(UserAccount user, UUID familyId) {
        TokenService.AccessToken access = tokens.issueAccessToken(user);
        String refresh = tokens.newRefreshTokenValue();
        Instant now = clock.instant();
        refreshTokens.save(new RefreshToken(user, TokenService.hash(refresh), familyId,
                now.plus(props.refreshTokenTtl()), now));
        long expiresIn = access.expiresAt().getEpochSecond() - now.getEpochSecond();
        return new TokenResponse(access.value(), "Bearer", expiresIn, refresh);
    }
}
