package com.aegisid.user;

import java.util.UUID;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Request/response shapes. Requests are allow-lists: only these fields bind, and unknown fields are
 * rejected (spring.jackson.deserialization.fail-on-unknown-properties). Responses never expose the hash.
 */
public final class UserDtos {

    private UserDtos() {
    }

    public static final String NAME_PATTERN = "^[\\p{L}][\\p{L} .'-]*$";

    public record UserView(UUID id, String email, String displayName, String role) {

        public static UserView of(UserAccount u) {
            return new UserView(u.getId(), u.getEmail(), u.getDisplayName(), u.getRole().name());
        }
    }

    /** Users may change their display name only. Role changes go through the admin API. */
    public record UpdateProfileRequest(
            @NotBlank @Size(max = 64) @Pattern(regexp = NAME_PATTERN) String displayName) {
    }

    public record RoleChangeRequest(@NotNull Role role) {
    }
}
