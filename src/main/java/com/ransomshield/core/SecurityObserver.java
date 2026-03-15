package com.ransomshield.core;

import com.ransomshield.monitor.DecoyFile;
import com.ransomshield.security.SecurityBreachException;

import java.util.List;

/**
 * SecurityObserver — Observer interface for the RansomShield
 * Observer design pattern.
 *
 * <p>Any class that wants to be notified when a file-system event
 * occurs or a security breach is detected should implement this
 * interface and register itself with the {@link FileWatcher} (Subject).
 */
public interface SecurityObserver {

    /**
     * Called by the Subject when a file-system event is detected.
     *
     * @param eventType   the kind of event (e.g. "MODIFIED", "DELETED")
     * @param fileName    the name of the affected file
     * @param decoyFiles  the current list of registered decoy files
     */
    void onFileEvent(String eventType, String fileName, List<DecoyFile> decoyFiles);

    /**
     * Called by the Subject when a decoy file integrity check fails,
     * indicating a potential security breach.
     *
     * @param exception  the exception describing the breach
     * @param decoyFiles the current list of registered decoy files
     */
    void onSecurityBreach(SecurityBreachException exception, List<DecoyFile> decoyFiles);
}
