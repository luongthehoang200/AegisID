package com.aegisid.user;

import java.util.UUID;

import com.aegisid.user.UserDtos.UpdateProfileRequest;
import com.aegisid.user.UserDtos.UserView;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/users")
public class UserController {

    private final UserRepository users;

    public UserController(UserRepository users) {
        this.users = users;
    }

    @GetMapping("/me")
    public UserView me(@AuthenticationPrincipal Jwt jwt) {
        return UserView.of(load(UUID.fromString(jwt.getSubject())));
    }

    // Authorization runs BEFORE the lookup, so a stranger gets 403 whether or not the id exists:
    // the API does not reveal which ids are real.
    @GetMapping("/{id}")
    @PreAuthorize("@authz.isSelfOrAdmin(authentication, #id)")
    public UserView get(@PathVariable UUID id) {
        return UserView.of(load(id));
    }

    @PatchMapping("/{id}")
    @PreAuthorize("@authz.isSelfOrAdmin(authentication, #id)")
    @Transactional
    public UserView updateProfile(@PathVariable UUID id, @Valid @RequestBody UpdateProfileRequest request) {
        UserAccount user = load(id);
        user.setDisplayName(request.displayName().strip());
        return UserView.of(user);
    }

    private UserAccount load(UUID id) {
        return users.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }
}
