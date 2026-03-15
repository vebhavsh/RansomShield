package com.ransomshield.security;

import com.ransomshield.core.SecurityObserver;
import com.ransomshield.monitor.DecoyFile;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * AlertManager — Singleton Observer that aggregates security alerts
 * from the {@link com.ransomshield.core.FileWatcher} Subject.
 *
 * <p>Design highlights:
 * <ul>
 *   <li><strong>Singleton</strong> — only one instance manages all
 *       alerts across the application.</li>
 *   <li><strong>Observer</strong> — implements {@link SecurityObserver}
 *       to receive real-time notifications from the Subject.</li>
 *   <li><strong>Streams &amp; Lambdas</strong> — uses Java Streams to
 *       filter and count compromised decoy files.</li>
 * </ul>
 */
public final class AlertManager implements SecurityObserver {

    // ── Singleton ───────────────────────────────────────────────────
    private static volatile AlertManager instance;

    /**
     * Returns the single AlertManager instance (thread-safe, lazy).
     */
    public static AlertManager getInstance() {
        if (instance == null) {
            synchronized (AlertManager.class) {
                if (instance == null) {
                    instance = new AlertManager();
                }
            }
        }
        return instance;
    }

    // ── Fields ──────────────────────────────────────────────────────
    private final List<String> alertLog;
    private int totalBreachesDetected;

    private AlertManager() {
        this.alertLog = Collections.synchronizedList(new ArrayList<>());
        this.totalBreachesDetected = 0;
    }

    // ── Observer callbacks ──────────────────────────────────────────

    /**
     * Called when a general file-system event is detected.
     * Uses Java Streams and Lambdas to assess the current state of
     * all decoy files.
     */
    @Override
    public void onFileEvent(String eventType, String fileName,
                            List<DecoyFile> decoyFiles) {

        String entry = String.format("[AlertManager] Event: %s — File: %s", eventType, fileName);
        alertLog.add(entry);

        // Use Streams + Lambdas to count compromised decoy files
        long compromisedCount = countCompromisedFiles(decoyFiles);

        if (compromisedCount > 0) {
            alertLog.add(String.format(
                    "[AlertManager] ⚠ %d of %d decoy file(s) compromised!",
                    compromisedCount, decoyFiles.size()));
        }
    }

    /**
     * Called when a security breach is confirmed by the Subject.
     */
    @Override
    public void onSecurityBreach(SecurityBreachException exception,
                                 List<DecoyFile> decoyFiles) {

        totalBreachesDetected++;

        String entry = String.format(
                "[AlertManager] 🚨 BREACH #%d — %s",
                totalBreachesDetected, exception.getMessage());
        alertLog.add(entry);

        // Stream over all decoys to build a full status report
        long compromisedCount = countCompromisedFiles(decoyFiles);
        long safeCount = decoyFiles.size() - compromisedCount;

        alertLog.add(String.format(
                "[AlertManager] Status: %d compromised, %d safe (of %d total)",
                compromisedCount, safeCount, decoyFiles.size()));
    }

    // ── Stream-based analysis ───────────────────────────────────────

    /**
     * Filters through the given decoy files using Java Streams and
     * Lambda expressions, checking each file's integrity to determine
     * how many are currently compromised.
     *
     * @param decoyFiles the list of decoy files to inspect
     * @return the number of compromised (tampered / missing) files
     */
    public long countCompromisedFiles(List<DecoyFile> decoyFiles) {
        return decoyFiles.stream()
                .filter(decoy -> {
                    try {
                        decoy.checkIntegrity();
                        return false; // integrity OK → not compromised
                    } catch (SecurityBreachException e) {
                        return true;  // integrity failed → compromised
                    }
                })
                .count();
    }

    /**
     * Returns a list of only the compromised decoy files, using
     * Streams and Lambdas for filtering.
     *
     * @param decoyFiles the list of decoy files to inspect
     * @return a filtered list containing only compromised files
     */
    public List<DecoyFile> getCompromisedFiles(List<DecoyFile> decoyFiles) {
        return decoyFiles.stream()
                .filter(decoy -> {
                    try {
                        decoy.checkIntegrity();
                        return false;
                    } catch (SecurityBreachException e) {
                        return true;
                    }
                })
                .toList();
    }

    // ── Accessors ───────────────────────────────────────────────────

    /**
     * Returns an unmodifiable snapshot of the alert log.
     */
    public List<String> getAlertLog() {
        return List.copyOf(alertLog);
    }

    /**
     * Returns the total number of breaches detected so far.
     */
    public int getTotalBreachesDetected() {
        return totalBreachesDetected;
    }

    /**
     * Clears all recorded alerts and resets counters.
     */
    public void reset() {
        alertLog.clear();
        totalBreachesDetected = 0;
    }
}
