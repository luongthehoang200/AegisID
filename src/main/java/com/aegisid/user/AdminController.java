package com.aegisid.user;

import java.util.List;
import java.util.UUID;

import com.aegisid.audit.AuditLogger;
import com.aegisid.user.UserDtos.RoleChangeRequest;
import com.aegisid.user.UserDtos.UserView;
import jakarta.validation.Valid;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Admin API. Protected twice: the URL rule in SecurityConfig AND @PreAuthorize on each method
 * (defence in depth: a later URL-rule mistake does not open these endpoints).
 */
@RestController
@RequestMapping("/api/admin/users")
public class AdminController {

    private static final int MAX_PAGE_SIZE = 100;

    private final UserRepository users;
    private final AuditLogger audit;

    public AdminController(UserRepository users, AuditLogger audit) {
        this.users = users;
        this.audit = audit;
    }

    @GetMapping
    @PreAuthorize("hasRole('IAM_ADMIN')")
    public List<UserView> list(@RequestParam(defaultValue = "0") int page,
                               @RequestParam(defaultValue = "20") int size) {
        PageRequest request = PageRequest.of(Math.max(0, page), Math.min(Math.max(1, size), MAX_PAGE_SIZE),
                Sort.by("createdAt"));
        return users.findAll(request).map(UserView::of).getContent();
    }

    @PatchMapping("/{id}/role")
    @PreAuthorize("hasRole('IAM_ADMIN')")
    @Transactional
    public UserView changeRole(@PathVariable UUID id,
                               @Valid @RequestBody RoleChangeRequest request,
                               @AuthenticationPrincipal Jwt admin) {
        if (id.toString().equals(admin.getSubject())) {
            // Prevents an admin from locking the last admin out by accident.
            throw new ResponseStatusException(HttpStatus.CONFLICT, "cannot_change_own_role");
        }
        UserAccount user = users.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        Role previous = user.getRole();
        user.setRole(request.role());
        audit.record("role_change", AuditLogger.Outcome.SUCCESS, admin.getSubject(),
                "target=" + id + " from=" + previous + " to=" + request.role());
        return UserView.of(user);
    }
}
