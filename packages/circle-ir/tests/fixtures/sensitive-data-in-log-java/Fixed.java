// CWE-532 fixture: the same service as Vulnerable.java with the secrets kept
// out of the logs. Must produce no `sensitive-data-in-log` finding.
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
        LOG.info("login attempt user={} passwordLength={}", username, password.length());
        LOG.debug("calling identity provider with key id " + Masking.last4(this.apiKey));
        logger.warn("password policy: " + account.getPasswordPolicy());
        LOGGER.fine(String.format("session token hash %s", Digests.sha256(account.sessionToken)));
        LOGGER.severe("card on file ending " + account.cardLast4);
        LOG.info("token count {}", account.tokenCount);
        return account.matches(username, password);
    }
}
