package com.ransomshield.security;

import java.nio.file.Path;
import java.util.Collections;
import java.util.List;

/**
 * SecurityBreachException — Checked exception thrown when file
 * tampering or a security breach is detected.
 *
 * <p>Now enhanced with Threat Intelligence data to provide exact
 * details on the breach event to the user interface.
 */
public class SecurityBreachException extends Exception {

    private final Path victimFile;
    private final String action;
    private final List<Path> suspectedMalware;

    /**
     * Constructs a detailed threat intelligence breach exception.
     *
     * @param message          description of the breach
     * @param cause            underlying exception (e.g., IOException), or null
     * @param victimFile       the decoy file that was modified or deleted
     * @param action           the action performed (e.g., "MODIFIED" or "DELETED")
     * @param suspectedMalware a list of recently created suspicious files
     */
    public SecurityBreachException(String message, Throwable cause,
                                   Path victimFile, String action,
                                   List<Path> suspectedMalware) {
        super(message, cause);
        this.victimFile = victimFile;
        this.action = action;
        this.suspectedMalware = suspectedMalware != null
                ? List.copyOf(suspectedMalware)
                : Collections.emptyList();
    }

    /**
     * Legacy constructor for when exact threat intel is not yet contextually available.
     */
    public SecurityBreachException(String message) {
        this(message, null, null, "UNKNOWN", Collections.emptyList());
    }

    /**
     * Legacy constructor with cause.
     */
    public SecurityBreachException(String message, Throwable cause) {
        this(message, cause, null, "UNKNOWN", Collections.emptyList());
    }

    public Path getVictimFile() {
        return victimFile;
    }

    public String getAction() {
        return action;
    }

    public List<Path> getSuspectedMalware() {
        return suspectedMalware;
    }
}
