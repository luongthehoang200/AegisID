package com.aegisid.security;

import java.util.UUID;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * Object-level authorization used from {@code @PreAuthorize("@authz....")}.
 * This is the BOLA/IDOR defence: a valid token is not enough, the caller must own the object.
 */
@Component("authz")
public class AuthorizationRules {

    public static final String ADMIN_AUTHORITY = "ROLE_IAM_ADMIN";

    public boolean isSelfOrAdmin(Authentication auth, UUID userId) {
        if (auth == null || !auth.isAuthenticated() || userId == null) {
            return false;
        }
        boolean admin = auth.getAuthorities().stream()
                .anyMatch(a -> ADMIN_AUTHORITY.equals(a.getAuthority()));
        // For a JWT, getName() is the "sub" claim, which we set to the user's id.
        return admin || userId.toString().equals(auth.getName());
    }
}
