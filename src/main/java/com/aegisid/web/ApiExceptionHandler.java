package com.aegisid.web;

import java.util.List;
import java.util.Map;

import com.aegisid.auth.InvalidCredentialsException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Short, generic error bodies: field names only (never the rejected value), no stack traces.
 * Deliberately no catch-all Exception handler: AccessDeniedException must reach Spring Security
 * so it becomes a 403, and everything else falls back to Boot's /error with details turned off.
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<Map<String, Object>> invalid(MethodArgumentNotValidException ex) {
        List<String> fields = ex.getBindingResult().getFieldErrors().stream()
                .map(e -> e.getField())
                .distinct()
                .sorted()
                .toList();
        return ResponseEntity.badRequest().body(Map.of("error", "validation_failed", "fields", fields));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<Map<String, Object>> unreadable(HttpMessageNotReadableException ex) {
        // Also covers unknown fields (mass-assignment attempts) and invalid enum values.
        return ResponseEntity.badRequest().body(Map.of("error", "malformed_request"));
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    ResponseEntity<Map<String, Object>> unauthorized(InvalidCredentialsException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid_credentials"));
    }
}
