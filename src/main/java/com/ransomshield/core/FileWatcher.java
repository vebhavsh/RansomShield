package com.ransomshield.core;

import com.ransomshield.monitor.DecoyFile;
import com.ransomshield.security.SecurityBreachException;

import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.*;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * FileWatcher — <strong>Subject</strong> in the Observer design pattern.
 *
 * <p>Monitors a user-selected directory for suspicious file-system events
 * using the {@link WatchService} API and notifies registered
 * {@link SecurityObserver} instances whenever an event occurs or a
 * security breach is detected.
 *
 * <p>Key design points:
 * <ul>
 *   <li>The watch loop runs on a dedicated daemon {@link Thread} so
 *       it never blocks the Swing EDT or main thread.</li>
 *   <li>Decoy (honeypot) files are physically written to disk using
 *       both byte-oriented ({@link FileOutputStream}) and
 *       character-oriented ({@link FileWriter}) streams.</li>
 *   <li>All I/O operations are wrapped in robust
 *       {@code try-catch-finally} blocks.</li>
 *   <li>Observers are stored in a {@link CopyOnWriteArrayList} for
 *       thread-safe iteration from the watch thread.</li>
 * </ul>
 */
public class FileWatcher {

    // ── Constants ───────────────────────────────────────────────────
    private static final String DECOY_BIN_NAME  = ".shield_decoy.bin";
    private static final String DECOY_TXT_NAME  = ".shield_decoy.txt";
    private static final byte[] DECOY_BIN_BYTES = {
            0x52, 0x41, 0x4E, 0x53, 0x4F, 0x4D, 0x53, 0x48,  // "RANSOMSH"
            0x49, 0x45, 0x4C, 0x44, 0x2D, 0x44, 0x45, 0x43,  // "IELD-DEC"
            0x4F, 0x59                                         // "OY"
    };
    private static final String DECOY_TXT_CONTENT =
            "## RansomShield Decoy File\n"
            + "This file is a canary used by RansomShield to detect ransomware.\n"
            + "DO NOT MODIFY OR DELETE THIS FILE.\n"
            + "Timestamp: " + System.currentTimeMillis() + "\n";

    // ── Fields ──────────────────────────────────────────────────────
    private final Path watchDirectory;
    private final List<DecoyFile> decoyFiles;
    private final Consumer<String> logCallback;
    private final List<SecurityObserver> observers;
    private final List<Path> suspiciousCreatedFiles;

    private volatile boolean running;
    private volatile boolean breached;
    private Thread watchThread;
    private WatchService watchService;

    /**
     * Creates a FileWatcher for the given directory.
     *
     * @param watchDirectory the directory to monitor
     * @param logCallback    callback to receive log messages (e.g. GUI log area)
     */
    public FileWatcher(Path watchDirectory, Consumer<String> logCallback) {
        this.watchDirectory = watchDirectory;
        this.logCallback = logCallback != null ? logCallback : System.out::println;
        this.decoyFiles = new ArrayList<>();
        this.observers = new CopyOnWriteArrayList<>();
        this.suspiciousCreatedFiles = new CopyOnWriteArrayList<>();
        this.running = false;
        this.breached = false;
    }

    // ── Observer (Subject) Management ───────────────────────────────

    /**
     * Registers an observer to be notified of file events and breaches.
     *
     * @param observer the observer to add
     */
    public void addObserver(SecurityObserver observer) {
        if (observer != null && !observers.contains(observer)) {
            observers.add(observer);
            log("[FileWatcher] Observer registered: " + observer.getClass().getSimpleName());
        }
    }

    /**
     * Removes a previously registered observer.
     *
     * @param observer the observer to remove
     */
    public void removeObserver(SecurityObserver observer) {
        observers.remove(observer);
        log("[FileWatcher] Observer removed: " + observer.getClass().getSimpleName());
    }

    /**
     * Notifies all registered observers about a file-system event.
     */
    private void notifyObserversFileEvent(String eventType, String fileName) {
        List<DecoyFile> snapshot = List.copyOf(decoyFiles);
        for (SecurityObserver observer : observers) {
            observer.onFileEvent(eventType, fileName, snapshot);
        }
    }

    /**
     * Notifies all registered observers about a security breach.
     */
    private void notifyObserversBreach(SecurityBreachException exception) {
        List<DecoyFile> snapshot = List.copyOf(decoyFiles);
        for (SecurityObserver observer : observers) {
            observer.onSecurityBreach(exception, snapshot);
        }
    }

    // ── Decoy File Creation ─────────────────────────────────────────

    /**
     * Creates decoy (honeypot) files inside the watched directory.
     * <ul>
     *   <li>Binary decoy  — written with {@link FileOutputStream}</li>
     *   <li>Text decoy    — written with {@link FileWriter}</li>
     * </ul>
     *
     * @throws IOException if the files cannot be created
     */
    public void createDecoyFiles() throws IOException {
        createBinaryDecoy();
        createTextDecoy();
        registerDecoys();
        log("[FileWatcher] Decoy files deployed in: " + watchDirectory);
    }

    /**
     * Writes the binary decoy file using a byte-oriented stream.
     */
    private void createBinaryDecoy() throws IOException {
        Path binPath = watchDirectory.resolve(DECOY_BIN_NAME);
        FileOutputStream fos = null;
        try {
            fos = new FileOutputStream(binPath.toFile());
            fos.write(DECOY_BIN_BYTES);
            fos.flush();
            log("[FileWatcher] Binary decoy created: " + binPath);
        } catch (IOException e) {
            log("[FileWatcher] ERROR creating binary decoy: " + e.getMessage());
            throw e;
        } finally {
            if (fos != null) {
                try {
                    fos.close();
                } catch (IOException closeEx) {
                    log("[FileWatcher] WARNING — failed to close binary stream: "
                            + closeEx.getMessage());
                }
            }
        }
    }

    /**
     * Writes the text decoy file using a character-oriented stream.
     */
    private void createTextDecoy() throws IOException {
        Path txtPath = watchDirectory.resolve(DECOY_TXT_NAME);
        FileWriter fw = null;
        try {
            fw = new FileWriter(txtPath.toFile());
            fw.write(DECOY_TXT_CONTENT);
            fw.flush();
            log("[FileWatcher] Text decoy created: " + txtPath);
        } catch (IOException e) {
            log("[FileWatcher] ERROR creating text decoy: " + e.getMessage());
            throw e;
        } finally {
            if (fw != null) {
                try {
                    fw.close();
                } catch (IOException closeEx) {
                    log("[FileWatcher] WARNING — failed to close text stream: "
                            + closeEx.getMessage());
                }
            }
        }
    }

    /**
     * Registers the decoy files so their integrity can be verified later.
     */
    private void registerDecoys() throws IOException {
        try {
            decoyFiles.add(new DecoyFile(watchDirectory.resolve(DECOY_BIN_NAME)));
            decoyFiles.add(new DecoyFile(watchDirectory.resolve(DECOY_TXT_NAME)));
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 unavailable — cannot register decoys", e);
        }
    }

    // ── Watch Loop ──────────────────────────────────────────────────

    /**
     * Starts the background monitoring thread.
     * The thread is a daemon so it won't prevent JVM shutdown.
     *
     * @throws IOException           if the WatchService cannot be created
     * @throws IllegalStateException if the watcher is already running
     */
    public void start() throws IOException {
        if (running) {
            throw new IllegalStateException("FileWatcher is already running.");
        }

        watchService = FileSystems.getDefault().newWatchService();
        watchDirectory.register(watchService,
                StandardWatchEventKinds.ENTRY_CREATE,
                StandardWatchEventKinds.ENTRY_MODIFY,
                StandardWatchEventKinds.ENTRY_DELETE);

        running = true;
        breached = false;

        watchThread = new Thread(this::watchLoop, "FileWatcher-Thread");
        watchThread.setDaemon(true);
        watchThread.start();

        log("[FileWatcher] Monitoring started on: " + watchDirectory);
    }

    /**
     * Stops the monitoring thread and releases resources.
     */
    public void stop() {
        running = false;

        // Interrupt the watch thread to break out of take()
        if (watchThread != null) {
            watchThread.interrupt();
        }

        // Close the WatchService to unblock the take() call
        if (watchService != null) {
            try {
                watchService.close();
            } catch (IOException e) {
                log("[FileWatcher] WARNING — error closing WatchService: "
                        + e.getMessage());
            }
        }

        log("[FileWatcher] Monitoring stopped.");
    }

    /**
     * Emergency shutdown — safe to call directly from the Swing EDT.
     *
     * <p>Performs only non-blocking operations:
     * <ol>
     *   <li>Sets the {@code running} flag to {@code false}.</li>
     *   <li>Calls {@link WatchService#close()} which immediately
     *       causes the blocking {@code take()} call on the watch
     *       thread to throw {@link ClosedWatchServiceException}.</li>
     *   <li>Interrupts the watch thread as a secondary signal.</li>
     * </ol>
     *
     * <p>No logging, no I/O, no thread joins — just signal and close.
     */
    public void shutdownNow() {
        running = false;

        if (watchService != null) {
            try {
                watchService.close();
            } catch (IOException ignored) {
                // Best-effort close — cannot block the EDT with logging
            }
        }

        if (watchThread != null) {
            watchThread.interrupt();
        }
    }

    /**
     * The main watch loop executed on the background thread.
     * Blocks on {@link WatchService#take()} until an event arrives
     * or the service is closed.
     */
    private void watchLoop() {
        try {
            while (running) {
                WatchKey key = null;
                try {
                    key = watchService.take(); // blocks until event or close
                } catch (ClosedWatchServiceException e) {
                    // Service was closed by stop() — exit gracefully
                    break;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }

                for (WatchEvent<?> event : key.pollEvents()) {
                    handleEvent(event);
                }

                boolean valid = key.reset();
                if (!valid) {
                    log("[FileWatcher] Watch key invalidated. Directory may "
                            + "have been deleted.");
                    break;
                }
            }
        } finally {
            running = false;
            log("[FileWatcher] Watch loop terminated.");
        }
    }

    /**
     * Processes a single file-system event and checks decoy integrity.
     */
    private void handleEvent(WatchEvent<?> event) {
        if (breached) return; // Drop file events if a breach is already detected

        WatchEvent.Kind<?> kind = event.kind();

        // Overflow events can be ignored
        if (kind == StandardWatchEventKinds.OVERFLOW) {
            log("[FileWatcher] Event overflow detected — some events may "
                    + "have been lost.");
            return;
        }

        @SuppressWarnings("unchecked")
        WatchEvent<Path> pathEvent = (WatchEvent<Path>) event;
        Path fileName = pathEvent.context();
        Path absolutePath = watchDirectory.resolve(fileName);

        // Track suspicious created files
        if (kind == StandardWatchEventKinds.ENTRY_CREATE) {
            String lowerName = fileName.toString().toLowerCase();
            if (lowerName.endsWith(".exe") || lowerName.endsWith(".sh") ||
                lowerName.endsWith(".bat") || lowerName.endsWith(".vbs")) {
                suspiciousCreatedFiles.add(absolutePath);
                log("[FileWatcher] SUSPICIOUS FILE CREATED: " + absolutePath);
            }
            return; // Created files don't trigger decoy checks
        }

        String eventType;
        if (kind == StandardWatchEventKinds.ENTRY_MODIFY) {
            eventType = "MODIFIED";
            log("[FileWatcher] FILE MODIFIED: " + absolutePath);
        } else if (kind == StandardWatchEventKinds.ENTRY_DELETE) {
            eventType = "DELETED";
            log("[FileWatcher] FILE DELETED:  " + absolutePath);
        } else {
            eventType = "UNKNOWN";
        }

        // Notify all observers about this file event
        notifyObserversFileEvent(eventType, absolutePath.toString());

        // Check all decoy files for tampering, passing context for threat intel
        verifyDecoys(eventType, absolutePath);
    }

    /**
     * Iterates through registered decoy files and verifies their integrity.
     */
    private void verifyDecoys(String triggerAction, Path triggerPath) {
        if (breached) return; // Discard extra checks if already breached

        for (DecoyFile decoy : decoyFiles) {
            try {
                decoy.checkIntegrity();
            } catch (SecurityBreachException e) {
                breached = true; // Trip the circuit breaker

                log("╔══════════════════════════════════════════════╗");
                log("║  \u26A0  SECURITY BREACH DETECTED!               ║");
                log("╚══════════════════════════════════════════════╝");
                log("[ALERT] " + e.getMessage());

                // Construct enhanced threat intel exception
                SecurityBreachException intelEx = new SecurityBreachException(
                        e.getMessage(), e.getCause(), triggerPath, triggerAction, suspiciousCreatedFiles);

                // Notify all observers about the breach (once)
                notifyObserversBreach(intelEx);

                onSecurityBreach(intelEx);

                // Stop checking decoys (we already fired the breach sequence)
                break;
            }
        }
    }

    /**
     * Hook called when a security breach is detected.
     * Subclasses or future logic can override behavior here.
     */
    protected void onSecurityBreach(SecurityBreachException e) {
        log("[FileWatcher] ⚠ BREACH RESPONSE ACTIVATED: " + e.getMessage());

        // Attempt to set all decoy files as read-only to prevent further tampering
        for (DecoyFile decoy : decoyFiles) {
            java.io.File file = decoy.getFilePath().toFile();
            if (file.exists() && file.setReadOnly()) {
                log("[FileWatcher] Locked file (read-only): " + decoy.getFilePath());
            }
        }

        // Trigger audible alert
        try {
            java.awt.Toolkit.getDefaultToolkit().beep();
        } catch (Exception ignored) {
            // Headless environments may not support beep
        }

        log("[FileWatcher] Protective measures engaged — files locked, alert triggered.");
    }

    // ── Utility ─────────────────────────────────────────────────────

    private void log(String message) {
        logCallback.accept(message);
    }

    public boolean isRunning() {
        return running;
    }

    public Path getWatchDirectory() {
        return watchDirectory;
    }

    public List<DecoyFile> getDecoyFiles() {
        return List.copyOf(decoyFiles);
    }
}
