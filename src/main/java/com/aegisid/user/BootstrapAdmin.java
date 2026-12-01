package com.aegisid.user;

import java.time.Clock;

import com.aegisid.config.AegisProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/** Creates the first IAM admin from env vars on startup, if one is configured and does not exist yet. */
@Component
public class BootstrapAdmin implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapAdmin.class);

    private final AegisProperties.BootstrapAdmin props;
    private final UserRepository users;
    private final PasswordEncoder encoder;
    private final Clock clock;

    public BootstrapAdmin(AegisProperties.BootstrapAdmin props, UserRepository users,
                          PasswordEncoder encoder, Clock clock) {
        this.props = props;
        this.users = users;
        this.encoder = encoder;
        this.clock = clock;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (!StringUtils.hasText(props.email()) || !StringUtils.hasText(props.password())) {
            return;
        }
        if (props.password().length() < 12) {
            throw new IllegalStateException("AEGIS_ADMIN_PASSWORD must be at least 12 characters");
        }
        String email = props.email().strip().toLowerCase();
        if (users.existsByEmailIgnoreCase(email)) {
            return;
        }
        users.save(new UserAccount(email, "IAM Admin", encoder.encode(props.password()), Role.IAM_ADMIN, clock.instant()));
        log.info("Bootstrap IAM admin account created");
    }
}
