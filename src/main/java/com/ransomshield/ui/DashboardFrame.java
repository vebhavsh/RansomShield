package com.ransomshield.ui;

import com.ransomshield.core.FileWatcher;
import com.ransomshield.core.SecurityObserver;
import com.ransomshield.monitor.DecoyFile;
import com.ransomshield.security.AlertManager;
import com.ransomshield.security.SecurityBreachException;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.nio.file.Path;
import java.util.List;

/**
 * DashboardFrame — Main dark-themed Swing dashboard for RansomShield.
 *
 * <p>Implements {@link SecurityObserver} so it can be registered with
 * the {@link FileWatcher} (Subject). When a breach is detected, the
 * status panel instantly turns red and the alert log is updated.
 *
 * <p>All button listeners use <strong>Lambda expressions</strong>.
 */
public class DashboardFrame extends JFrame implements SecurityObserver {

    // ── Color Palette ───────────────────────────────────────────────
    private static final Color BG_DARK       = new Color(24, 24, 28);
    private static final Color BG_PANEL      = new Color(32, 32, 38);
    private static final Color ACCENT_CYAN   = new Color(0, 200, 255);
    private static final Color TEXT_PRIMARY   = new Color(230, 230, 230);
    private static final Color TEXT_SECONDARY = new Color(140, 140, 150);
    private static final Color BTN_DEPLOY    = new Color(0, 150, 220);
    private static final Color BTN_STOP      = new Color(180, 50, 50);
    private static final Color BTN_KILL      = new Color(30, 0, 0);
    private static final Color BORDER_COLOR  = new Color(55, 55, 65);
    private static final Color LOG_GREEN     = new Color(0, 220, 100);

    // ── UI Components ───────────────────────────────────────────────
    private StatusPanel statusPanel;
    private JTextArea logArea;
    private JButton deployButton;
    private JButton stopButton;
    private JLabel headerStatus;

    // ── Backend ─────────────────────────────────────────────────────
    private FileWatcher fileWatcher;
    private final AlertManager alertManager;

    public DashboardFrame() {
        super("RansomShield — Dashboard");
        this.alertManager = AlertManager.getInstance();
        initializeUI();
    }

    // ════════════════════════════════════════════════════════════════
    //  UI CONSTRUCTION
    // ════════════════════════════════════════════════════════════════

    private void initializeUI() {
        setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
        setSize(880, 620);
        setMinimumSize(new Dimension(680, 480));
        setLocationRelativeTo(null);
        getContentPane().setBackground(BG_DARK);

        // Window close confirmation
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                handleExit();
            }
        });

        // Root content
        JPanel root = new JPanel(new BorderLayout(0, 10));
        root.setBackground(BG_PANEL);
        root.setBorder(new EmptyBorder(14, 16, 14, 16));
        setContentPane(root);

        root.add(buildHeader(), BorderLayout.NORTH);
        root.add(buildCenter(), BorderLayout.CENTER);
        root.add(buildFooter(), BorderLayout.SOUTH);
    }

    // ── Header ──────────────────────────────────────────────────────

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout());
        header.setOpaque(false);
        header.setBorder(new EmptyBorder(0, 0, 6, 0));

        JLabel title = new JLabel("\uD83D\uDEE1  RansomShield");
        title.setFont(new Font("SansSerif", Font.BOLD, 24));
        title.setForeground(ACCENT_CYAN);
        header.add(title, BorderLayout.WEST);

        headerStatus = new JLabel("\u25CF  IDLE");
        headerStatus.setFont(new Font("SansSerif", Font.BOLD, 14));
        headerStatus.setForeground(TEXT_SECONDARY);
        header.add(headerStatus, BorderLayout.EAST);

        return header;
    }

    // ── Center: Status Panel + Log ──────────────────────────────────

    private JPanel buildCenter() {
        JPanel center = new JPanel(new BorderLayout(0, 10));
        center.setOpaque(false);

        // Status indicator
        statusPanel = new StatusPanel();
        center.add(statusPanel, BorderLayout.NORTH);

        // Log area
        logArea = new JTextArea();
        logArea.setEditable(false);
        logArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        logArea.setBackground(new Color(18, 18, 22));
        logArea.setForeground(TEXT_PRIMARY);
        logArea.setCaretColor(LOG_GREEN);
        logArea.setBorder(new EmptyBorder(10, 10, 10, 10));
        logArea.setText("[ RansomShield v1.0 ]\n");
        appendLog(">> System initialized. Awaiting deployment...");

        JScrollPane scroll = new JScrollPane(logArea);
        scroll.setBorder(BorderFactory.createLineBorder(BORDER_COLOR));
        scroll.getViewport().setBackground(new Color(18, 18, 22));
        center.add(scroll, BorderLayout.CENTER);

        return center;
    }

    // ── Footer: Control Buttons ─────────────────────────────────────

    private JPanel buildFooter() {
        JPanel footer = new JPanel(new FlowLayout(FlowLayout.CENTER, 14, 6));
        footer.setOpaque(false);

        // "Deploy Shields" button — uses Lambda ActionListener
        deployButton = createStyledButton("\u25B6  Deploy Shields", BTN_DEPLOY);
        deployButton.addActionListener(e -> onDeployShields());

        // "Stop" button — uses Lambda ActionListener
        stopButton = createStyledButton("\u25A0  Stop Monitoring", BTN_STOP);
        stopButton.setEnabled(false);
        stopButton.addActionListener(e -> onStopMonitoring());

        // "KILL SWITCH" button — emergency JVM termination (Lambda)
        JButton killButton = createStyledButton("\u2620  KILL SWITCH", BTN_KILL);
        killButton.setBackground(BTN_KILL);
        killButton.setFont(new Font("SansSerif", Font.BOLD, 14));
        killButton.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(120, 0, 0), 2),
                new EmptyBorder(10, 28, 10, 28)
        ));
        killButton.addActionListener(e -> System.exit(0));

        footer.add(deployButton);
        footer.add(stopButton);
        footer.add(killButton);

        return footer;
    }

    private JButton createStyledButton(String text, Color bg) {
        JButton btn = new JButton(text);
        btn.setFont(new Font("SansSerif", Font.BOLD, 14));
        btn.setForeground(Color.WHITE);
        btn.setBackground(bg);
        btn.setFocusPainted(false);
        btn.setBorderPainted(false);
        btn.setOpaque(true);
        btn.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(bg.darker(), 1),
                new EmptyBorder(10, 28, 10, 28)
        ));
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        // Hover effect — Lambda
        btn.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseEntered(java.awt.event.MouseEvent e) {
                if (btn.isEnabled()) btn.setBackground(bg.brighter());
            }
            @Override
            public void mouseExited(java.awt.event.MouseEvent e) {
                btn.setBackground(bg);
            }
        });

        return btn;
    }

    // ════════════════════════════════════════════════════════════════
    //  ACTION HANDLERS (Lambda-connected)
    // ════════════════════════════════════════════════════════════════

    /**
     * Deploys shields: lets the user pick a directory, then performs
     * all heavy I/O (decoy creation, WatchService setup) on a
     * {@link SwingWorker} background thread to keep the EDT responsive.
     */
    private void onDeployShields() {
        // Let the user choose a directory to protect (EDT — modal dialog)
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Select a directory to protect");
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        chooser.setAcceptAllFileFilterUsed(false);

        int result = chooser.showOpenDialog(this);
        if (result != JFileChooser.APPROVE_OPTION) {
            return; // user cancelled
        }

        File selectedDir = chooser.getSelectedFile();
        Path watchPath = selectedDir.toPath();

        // Disable buttons immediately to prevent double-click
        deployButton.setEnabled(false);
        stopButton.setEnabled(false);
        appendLog(">> Target directory: " + watchPath);
        appendLog(">> Deploying shields...");

        // ── All heavy I/O runs off the EDT via SwingWorker ──────
        new SwingWorker<FileWatcher, Void>() {
            @Override
            protected FileWatcher doInBackground() throws Exception {
                // Create the FileWatcher (Subject) with a log callback Lambda
                FileWatcher watcher = new FileWatcher(watchPath, msg -> appendLog(msg));

                // Register observers
                watcher.addObserver(DashboardFrame.this);
                watcher.addObserver(alertManager);

                // Deploy decoy files (disk I/O + SHA-256 hashing)
                watcher.createDecoyFiles();

                // Start background monitoring (creates WatchService)
                watcher.start();

                return watcher;
            }

            @Override
            protected void done() {
                try {
                    // Retrieve the watcher (re-throws any exception from doInBackground)
                    fileWatcher = get();

                    // Update UI state on the EDT
                    stopButton.setEnabled(true);
                    statusPanel.setActive();
                    headerStatus.setText("\u25CF  ACTIVE");
                    headerStatus.setForeground(LOG_GREEN);
                    appendLog(">> Shields deployed successfully. Monitoring active.");

                } catch (Exception ex) {
                    // Deployment failed — re-enable deploy button
                    deployButton.setEnabled(true);
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    appendLog(">> ERROR: " + cause.getMessage());
                    JOptionPane.showMessageDialog(DashboardFrame.this,
                            "Failed to deploy shields:\n" + cause.getMessage(),
                            "Deployment Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /**
     * Stops the FileWatcher and resets the UI.
     *
     * <p>Calls {@link FileWatcher#shutdownNow()} directly on the EDT —
     * this is safe because {@code shutdownNow()} performs only
     * non-blocking operations ({@code WatchService.close()} +
     * {@code Thread.interrupt()}).  The daemon watch thread will
     * exit on its own via {@code ClosedWatchServiceException}.
     */
    private void onStopMonitoring() {
        // Shut down the watcher directly on the EDT (non-blocking)
        if (fileWatcher != null) {
            fileWatcher.removeObserver(this);
            fileWatcher.removeObserver(alertManager);
            fileWatcher.shutdownNow();
            fileWatcher = null;
        }

        // Reset UI
        deployButton.setEnabled(true);
        stopButton.setEnabled(false);
        statusPanel.setSafe();
        headerStatus.setText("\u25CF  IDLE");
        headerStatus.setForeground(TEXT_SECONDARY);
        alertManager.reset();
        appendLog(">> Monitoring stopped. Shields disarmed.");
    }

    private void handleExit() {
        int confirm = JOptionPane.showConfirmDialog(this,
                "Are you sure you want to exit RansomShield?",
                "Confirm Exit",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE);
        if (confirm == JOptionPane.YES_OPTION) {
            if (fileWatcher != null) fileWatcher.stop();
            dispose();
            System.exit(0);
        }
    }

    // ════════════════════════════════════════════════════════════════
    //  SECURITY OBSERVER IMPLEMENTATION
    // ════════════════════════════════════════════════════════════════

    /**
     * Called by the FileWatcher Subject on every file event.
     * Runs on the watch thread, so UI updates are dispatched
     * to the EDT via SwingUtilities.invokeLater (Lambda).
     */
    @Override
    public void onFileEvent(String eventType, String fileName,
                            List<DecoyFile> decoyFiles) {
        SwingUtilities.invokeLater(() -> {
            appendLog(String.format("[Observer] Event: %s — %s", eventType, fileName));
        });
    }

    /**
     * Called by the FileWatcher Subject when a breach is detected.
     * Instantly turns the status panel RED and logs the alert.
     */
    @Override
    public void onSecurityBreach(SecurityBreachException exception,
                                 List<DecoyFile> decoyFiles) {
        // Precompute on the watch thread (disk I/O — uses Streams + Lambdas)
        final long compromised = alertManager.countCompromisedFiles(decoyFiles);
        final int total = decoyFiles.size();
        final String message = exception.getMessage();

        // Extract Threat Intelligence
        final Path victim = exception.getVictimFile();
        final String action = exception.getAction();
        final List<Path> malware = exception.getSuspectedMalware();

        SwingUtilities.invokeLater(() -> {
            // Flip the status panel to RED
            statusPanel.setBreach(String.format(
                    "%d of %d decoy file(s) compromised!", compromised, total));

            // Update header
            headerStatus.setText("\u25CF  BREACH");
            headerStatus.setForeground(StatusPanel.COLOR_BREACH);

            // Log the alert details
            appendLog("╔══════════════════════════════════════════════╗");
            appendLog("║  \u26A0  SECURITY BREACH — UI ALERT               ║");
            appendLog("╚══════════════════════════════════════════════╝");
            appendLog("[ALERT] " + message);
            appendLog(String.format("[ALERT] Compromised: %d / %d decoy files",
                    compromised, total));

            // Flash the window to grab attention
            toFront();
            requestFocus();
            Toolkit.getDefaultToolkit().beep();

            // Format exact malware list or indicate none
            String malwareListStr = malware.isEmpty() ? "None detected" : malware.toString();
            String victimStr = victim != null ? victim.toString() : "Unknown";

            // Show GUI Threat Intel popup
            String dialogText = String.format(
                    "CRITICAL ALERT!\nVictim File: %s\nAction: %s\nSuspected Malware: %s",
                    victimStr, action, malwareListStr);

            JOptionPane.showMessageDialog(DashboardFrame.this,
                    dialogText,
                    "Threat Detected",
                    JOptionPane.WARNING_MESSAGE);
        });
    }

    // ════════════════════════════════════════════════════════════════
    //  LOGGING
    // ════════════════════════════════════════════════════════════════

    /**
     * Appends a message to the log text area (thread-safe).
     */
    public void appendLog(String message) {
        SwingUtilities.invokeLater(() -> {
            logArea.append(message + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }
}
