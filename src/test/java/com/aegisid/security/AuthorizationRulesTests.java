package com.aegisid.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;

class AuthorizationRulesTests {

    private final AuthorizationRules rules = new AuthorizationRules();
    private final UUID alice = UUID.randomUUID();
    private final UUID bob = UUID.randomUUID();

    @Test
    void userCanReadSelf() {
        assertThat(rules.isSelfOrAdmin(new TestingAuthenticationToken(alice.toString(), null, "ROLE_USER"), alice)).isTrue();
    }

    @Test
    void userCannotReadSomeoneElse() {
        assertThat(rules.isSelfOrAdmin(new TestingAuthenticationToken(alice.toString(), null, "ROLE_USER"), bob)).isFalse();
    }

    @Test
    void adminCanReadAnyone() {
        assertThat(rules.isSelfOrAdmin(new TestingAuthenticationToken(alice.toString(), null, "ROLE_IAM_ADMIN"), bob)).isTrue();
    }

    @Test
    void missingAuthenticationIsDenied() {
        assertThat(rules.isSelfOrAdmin(null, alice)).isFalse();
    }
}
