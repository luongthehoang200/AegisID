package com.aegisid.security;

import java.io.IOException;

import com.aegisid.audit.AuditLogger;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandler;

/** Records every 403 (including failed @PreAuthorize ownership checks) in the audit log. */
public class AuditingAccessDeniedHandler implements AccessDeniedHandler {

    private final AccessDeniedHandler delegate = new BearerTokenAccessDeniedHandler();
    private final AuditLogger audit;

    public AuditingAccessDeniedHandler(AuditLogger audit) {
        this.audit = audit;
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
                       AccessDeniedException ex) throws IOException {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        audit.record("authorization", AuditLogger.Outcome.DENIED,
                auth == null ? null : auth.getName(), "access_denied", request);
        delegate.handle(request, response, ex);
    }
}
