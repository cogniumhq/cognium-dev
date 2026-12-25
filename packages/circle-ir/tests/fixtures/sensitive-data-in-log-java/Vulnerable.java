// CWE-532 fixture: secrets written to logs. Each line marked FLAG must produce
// exactly one `sensitive-data-in-log` finding.
package com.example.auth;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class LoginService {
    private static final Logger LOG = LoggerFactory.getLogger(LoginService.class);
    private static final java.util.logging.Logger LOGGER =
        java.util.logging.Logger.getLogger(LoginService.class.getName());

    private final String apiKey;
    private final Logger logger = LoggerFactory.getLogger("audit");

    public LoginService(String apiKey) {
        this.apiKey = apiKey;
    }

    public boolean login(Account account, String username, String password) {
        LOG.info("login attempt user={} password={}", username, password); // FLAG
        LOG.debug("calling identity provider with key " + this.apiKey); // FLAG
        logger.warn("stored credential: " + account.getPassword()); // FLAG
        LOGGER.fine(String.format("session token %s", account.sessionToken)); // FLAG
        LOGGER.severe("card on file " + account.creditCardNumber); // FLAG
        return account.matches(username, password);
    }
}
