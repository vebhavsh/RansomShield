package com.ransomshield.monitor;

import com.ransomshield.security.SecurityBreachException;

/**
 * Monitorable — Contract for any resource whose integrity can be verified.
 *
 * Implementing classes must provide a mechanism to check whether
 * their underlying data has been tampered with.
 */
public interface Monitorable {

    /**
     * Verifies the integrity of the resource.
     *
     * @throws SecurityBreachException if tampering or corruption is detected
     */
    void checkIntegrity() throws SecurityBreachException;
}
