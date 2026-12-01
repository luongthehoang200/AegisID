package com.aegisid.auth;

import java.util.Map;

import com.aegisid.auth.AuthDtos.LoginRequest;
import com.aegisid.auth.AuthDtos.LogoutRequest;
import com.aegisid.auth.AuthDtos.RefreshRequest;
import com.aegisid.auth.AuthDtos.RegisterRequest;
import com.aegisid.auth.AuthDtos.TokenResponse;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import jakarta.validation.Valid;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AuthController {

    private final AuthService auth;
    private final RSAKey signingKey;

    public AuthController(AuthService auth, RSAKey signingKey) {
        this.auth = auth;
        this.signingKey = signingKey;
    }

    @PostMapping("/api/auth/register")
    public ResponseEntity<Map<String, String>> register(@Valid @RequestBody RegisterRequest request) {
        auth.register(request);
        return ResponseEntity.accepted().body(Map.of("status", "registration_received"));
    }

    @PostMapping("/api/auth/login")
    public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest request) {
        return noStore(auth.login(request));
    }

    @PostMapping("/api/auth/refresh")
    public ResponseEntity<TokenResponse> refresh(@Valid @RequestBody RefreshRequest request) {
        return noStore(auth.refresh(request.refreshToken()));
    }

    @PostMapping("/api/auth/logout")
    public ResponseEntity<Void> logout(@AuthenticationPrincipal Jwt jwt,
                                       @Valid @RequestBody(required = false) LogoutRequest request) {
        auth.logout(jwt, request == null ? null : request.refreshToken());
        return ResponseEntity.noContent().build();
    }

    /** Public keys only, so other services can verify AegisID tokens locally. */
    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> jwks() {
        return new JWKSet(signingKey.toPublicJWK()).toJSONObject();
    }

    private static ResponseEntity<TokenResponse> noStore(TokenResponse body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
