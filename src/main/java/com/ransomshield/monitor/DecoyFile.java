package com.ransomshield.monitor;

import com.ransomshield.security.SecurityBreachException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * DecoyFile — A honeypot file placed in monitored directories.
 *
 * A decoy file is a harmless "canary" whose content should never change.
 * If its integrity check fails, it is a strong indicator that ransomware
 * (or another malicious actor) has tampered with the file system.
 *
 * Implements {@link Monitorable} so it can be checked by the monitoring
 * framework.
 */
public class DecoyFile implements Monitorable {

    private final Path filePath;
    private final String originalHash;

    /**
     * Creates a DecoyFile tracker for the given path.
     * The current content hash is recorded as the baseline.
     *
     * @param filePath path to the decoy file on disk
     * @throws IOException              if the file cannot be read
     * @throws NoSuchAlgorithmException if SHA-256 is unavailable
     */
    public DecoyFile(Path filePath) throws IOException, NoSuchAlgorithmException {
        this.filePath = filePath;
        this.originalHash = computeHash();
    }

    /**
     * Verifies that the decoy file has not been modified since creation.
     *
     * @throws SecurityBreachException if the file is missing, unreadable,
     *                                  or its content has changed
     */
    @Override
    public void checkIntegrity() throws SecurityBreachException {
        if (!Files.exists(filePath)) {
            throw new SecurityBreachException(
                    "Decoy file DELETED — potential ransomware activity: " + filePath);
        }

        try {
            String currentHash = computeHash();
            if (!currentHash.equals(originalHash)) {
                throw new SecurityBreachException(
                        "Decoy file TAMPERED — content hash mismatch: " + filePath
                                + " (expected " + originalHash + ", got " + currentHash + ")");
            }
        } catch (IOException e) {
            throw new SecurityBreachException(
                    "Decoy file UNREADABLE — possible encryption: " + filePath, e);
        } catch (NoSuchAlgorithmException e) {
            throw new SecurityBreachException(
                    "Integrity check failed — hashing algorithm unavailable", e);
        }
    }

    /**
     * Returns the path of this decoy file.
     */
    public Path getFilePath() {
        return filePath;
    }

    /**
     * Returns the original SHA-256 hash recorded at creation time.
     */
    public String getOriginalHash() {
        return originalHash;
    }

    // ── Internal helpers ────────────────────────────────────────────

    private String computeHash() throws IOException, NoSuchAlgorithmException {
        byte[] fileBytes = Files.readAllBytes(filePath);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hashBytes = digest.digest(fileBytes);
        return HexFormat.of().formatHex(hashBytes);
    }
}
