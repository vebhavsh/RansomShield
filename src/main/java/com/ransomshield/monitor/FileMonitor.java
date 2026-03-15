package com.ransomshield.monitor;

import java.io.IOException;
import java.nio.file.*;

/**
 * FileMonitor — Watches directories for suspicious file-system activity.
 *
 * Responsibilities:
 *   • Observe file creation, modification, deletion, and rename events
 *     using the {@link WatchService} API.
 *   • Forward anomalous patterns to the security layer for analysis.
 */
public class FileMonitor {

    private volatile boolean running;
    private Path watchDirectory;
    private WatchService watchService;
    private Thread watchThread;

    public FileMonitor(Path watchDirectory) {
        this.watchDirectory = watchDirectory;
        this.running = false;
    }

    /**
     * Starts monitoring the configured directory using a WatchService
     * on a dedicated daemon thread.
     */
    public void start() {
        if (running) {
            System.out.println("[FileMonitor] Already running.");
            return;
        }

        try {
            watchService = FileSystems.getDefault().newWatchService();
            watchDirectory.register(watchService,
                    StandardWatchEventKinds.ENTRY_CREATE,
                    StandardWatchEventKinds.ENTRY_MODIFY,
                    StandardWatchEventKinds.ENTRY_DELETE);
        } catch (IOException e) {
            System.err.println("[FileMonitor] ERROR: Could not start WatchService: "
                    + e.getMessage());
            return;
        }

        running = true;

        watchThread = new Thread(() -> {
            System.out.println("[FileMonitor] Monitoring started on: " + watchDirectory);
            try {
                while (running) {
                    WatchKey key;
                    try {
                        key = watchService.take(); // blocks until event
                    } catch (ClosedWatchServiceException e) {
                        break; // service closed by stop()
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }

                    for (WatchEvent<?> event : key.pollEvents()) {
                        WatchEvent.Kind<?> kind = event.kind();

                        if (kind == StandardWatchEventKinds.OVERFLOW) {
                            System.out.println("[FileMonitor] Event overflow detected.");
                            continue;
                        }

                        @SuppressWarnings("unchecked")
                        WatchEvent<Path> pathEvent = (WatchEvent<Path>) event;
                        Path fileName = pathEvent.context();

                        String eventType;
                        if (kind == StandardWatchEventKinds.ENTRY_CREATE) {
                            eventType = "CREATED";
                        } else if (kind == StandardWatchEventKinds.ENTRY_MODIFY) {
                            eventType = "MODIFIED";
                        } else if (kind == StandardWatchEventKinds.ENTRY_DELETE) {
                            eventType = "DELETED";
                        } else {
                            eventType = "UNKNOWN";
                        }

                        System.out.printf("[FileMonitor] %s: %s%n", eventType, fileName);
                    }

                    if (!key.reset()) {
                        System.out.println("[FileMonitor] Watch key invalidated. "
                                + "Directory may have been deleted.");
                        break;
                    }
                }
            } finally {
                running = false;
                System.out.println("[FileMonitor] Watch loop terminated.");
            }
        }, "FileMonitor-Thread");

        watchThread.setDaemon(true);
        watchThread.start();
    }

    /**
     * Stops the monitoring loop and releases resources.
     */
    public void stop() {
        running = false;

        if (watchService != null) {
            try {
                watchService.close();
            } catch (IOException e) {
                System.err.println("[FileMonitor] WARNING: Error closing WatchService: "
                        + e.getMessage());
            }
        }

        if (watchThread != null) {
            try {
                watchThread.join(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        System.out.println("[FileMonitor] Monitoring stopped.");
    }

    /**
     * Returns whether the monitor is currently active.
     */
    public boolean isRunning() {
        return running;
    }

    /**
     * Returns the directory currently being watched.
     */
    public Path getWatchDirectory() {
        return watchDirectory;
    }

    /**
     * Sets a new directory to watch.
     */
    public void setWatchDirectory(Path watchDirectory) {
        this.watchDirectory = watchDirectory;
    }
}
