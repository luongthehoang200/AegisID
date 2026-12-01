package com.aegisid.security;

import java.io.IOException;

import com.aegisid.audit.AuditLogger;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.web.AuthenticationEntryPoint;

/** Records every 401 in the audit log, then answers with the standard WWW-Authenticate: Bearer response. */
public class AuditingAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final AuthenticationEntryPoint delegate = new BearerTokenAuthenticationEntryPoint();
    private final AuditLogger audit;

    public AuditingAuthenticationEntryPoint(AuditLogger audit) {
        this.audit = audit;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException ex) throws IOException {
        audit.record("authentication", AuditLogger.Outcome.FAILURE, null, ex.getClass().getSimpleName(), request);
        delegate.commence(request, response, ex);
    }
}
