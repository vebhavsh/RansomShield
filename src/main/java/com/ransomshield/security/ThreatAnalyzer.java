package com.ransomshield.security;

import java.util.List;

/**
 * ThreatAnalyzer — Evaluates file-system events for ransomware indicators.
 *
 * Responsibilities:
 *   • Analyze patterns such as mass file renames, rapid encryption, and
 *     suspicious file extension changes.
 *   • Assign a threat score to each event batch.
 *   • Trigger alerts when thresholds are exceeded.
 */
public class ThreatAnalyzer {

    /** Threat score threshold that triggers an alert (0–100). */
    private int alertThreshold;

    /** Known file extensions commonly appended by ransomware. */
    private static final List<String> RANSOMWARE_EXTENSIONS = List.of(
            ".encrypted", ".locked", ".crypto", ".crypt", ".ransom",
            ".locky", ".cerber", ".zepto", ".wncry", ".wcry", ".zzzzz",
            ".aaa", ".abc", ".xyz", ".enc", ".crypted"
    );

    /** Suspicious keywords that may indicate malicious activity. */
    private static final List<String> SUSPICIOUS_KEYWORDS = List.of(
            "delete", "encrypt", "ransom", "lock", "cipher",
            "decrypt_instruction", "readme_for_decrypt", "how_to_recover"
    );

    /** Keywords suggesting mass/bulk operations. */
    private static final List<String> MASS_OPERATION_KEYWORDS = List.of(
            "batch", "mass", "bulk", "multiple", "all_files"
    );

    public ThreatAnalyzer() {
        this.alertThreshold = 75; // default threshold
    }

    /**
     * Analyzes a batch of file events and returns a threat score
     * using heuristic pattern matching.
     *
     * <p>Scoring breakdown:
     * <ul>
     *   <li>+40 — Known ransomware file extension detected</li>
     *   <li>+30 — Suspicious keyword found (encrypt, ransom, etc.)</li>
     *   <li>+30 — Mass-operation indicator present</li>
     * </ul>
     *
     * @param eventDescription human-readable description of the events
     * @return threat score between 0 (safe) and 100 (critical)
     */
    public int analyze(String eventDescription) {
        if (eventDescription == null || eventDescription.isBlank()) {
            return 0;
        }

        String lowerEvent = eventDescription.toLowerCase();
        int score = 0;

        // Check for known ransomware file extensions (+40)
        boolean extensionMatch = RANSOMWARE_EXTENSIONS.stream()
                .anyMatch(lowerEvent::contains);
        if (extensionMatch) {
            score += 40;
            System.out.println("[ThreatAnalyzer] Ransomware extension detected in: "
                    + eventDescription);
        }

        // Check for suspicious keywords (+30)
        boolean keywordMatch = SUSPICIOUS_KEYWORDS.stream()
                .anyMatch(lowerEvent::contains);
        if (keywordMatch) {
            score += 30;
            System.out.println("[ThreatAnalyzer] Suspicious keyword found in: "
                    + eventDescription);
        }

        // Check for mass-operation indicators (+30)
        boolean massOpMatch = MASS_OPERATION_KEYWORDS.stream()
                .anyMatch(lowerEvent::contains);
        if (massOpMatch) {
            score += 30;
            System.out.println("[ThreatAnalyzer] Mass-operation indicator in: "
                    + eventDescription);
        }

        // Cap the score at 100
        score = Math.min(score, 100);

        System.out.printf("[ThreatAnalyzer] Score: %d/100 for event: %s%n",
                score, eventDescription);
        return score;
    }

    /**
     * Checks whether the given score exceeds the alert threshold.
     */
    public boolean isAlert(int score) {
        return score >= alertThreshold;
    }

    public int getAlertThreshold() {
        return alertThreshold;
    }

    public void setAlertThreshold(int alertThreshold) {
        this.alertThreshold = alertThreshold;
    }
}
