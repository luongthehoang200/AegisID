package com.aegisid.auth;

/** One generic failure for bad email, bad password or a bad refresh token, so responses reveal nothing. */
public class InvalidCredentialsException extends RuntimeException {

    public InvalidCredentialsException() {
        super("invalid_credentials");
    }
}
