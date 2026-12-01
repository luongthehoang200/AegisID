package com.aegisid.audit;

import io.micrometer.core.instrument.MeterRegistry;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Structured audit trail for security decisions + a Prometheus counter per event.
 *
 * <p>Logs user IDs, never names, emails, passwords or tokens (data minimization).
 * Ship the AUDIT logger to append-only storage in production.
 */
@Component
public class AuditLogger {

    public enum Outcome { SUCCESS, FAILURE, DENIED }

    private static final Logger AUDIT = LoggerFactory.getLogger("AUDIT");

    private final MeterRegistry meters;

    public AuditLogger(MeterRegistry meters) {
        this.meters = meters;
    }

    public void record(String event, Outcome outcome, String principal, String reason) {
        HttpServletRequest request = null;
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            request = attrs.getRequest();
        }
        record(event, outcome, principal, reason, request);
    }

    public void record(String event, Outcome outcome, String principal, String reason, HttpServletRequest request) {
        meters.counter("aegis.security.events",
                "event", event,
                "outcome", outcome.name().toLowerCase()).increment();

        AUDIT.info("event={} outcome={} principal={} method={} path={} ip={} reason={}",
                event,
                outcome,
                clean(principal == null ? "anonymous" : principal),
                request == null ? "-" : request.getMethod(),
                request == null ? "-" : clean(request.getRequestURI()),
                request == null ? "-" : request.getRemoteAddr(),
                clean(reason));
    }

    /** Strips CR/LF so attacker-controlled values cannot forge extra log lines. */
    private static String clean(String value) {
        if (value == null) {
            return "-";
        }
        String flat = value.replaceAll("[\\r\\n\\t]", "_");
        return flat.length() > 200 ? flat.substring(0, 200) : flat;
    }
}
