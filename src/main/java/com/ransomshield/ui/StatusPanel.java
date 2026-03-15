package com.ransomshield.ui;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;

/**
 * StatusPanel — A visual status indicator that changes color to
 * reflect the current security state of the system.
 *
 * <ul>
 *   <li><strong>Green</strong> — all clear, no threats detected</li>
 *   <li><strong>Yellow</strong> — monitoring active, no issues yet</li>
 *   <li><strong>Red</strong> — security breach detected</li>
 * </ul>
 */
public class StatusPanel extends JPanel {

    // ── Color Palette ───────────────────────────────────────────────
    public static final Color COLOR_SAFE     = new Color(0, 180, 80);
    public static final Color COLOR_ACTIVE   = new Color(40, 180, 80);
    public static final Color COLOR_BREACH   = new Color(200, 40, 40);
    private static final Color TEXT_COLOR     = Color.WHITE;

    // ── Fields ──────────────────────────────────────────────────────
    private final JLabel statusIcon;
    private final JLabel statusText;
    private final JLabel detailText;
    private Color currentColor;

    public StatusPanel() {
        currentColor = COLOR_SAFE;
        setLayout(new BorderLayout(10, 4));
        setBackground(currentColor);
        setBorder(new EmptyBorder(18, 24, 18, 24));
        setPreferredSize(new Dimension(0, 100));

        // Top row: icon + status text
        JPanel topRow = new JPanel(new FlowLayout(FlowLayout.CENTER, 10, 0));
        topRow.setOpaque(false);

        statusIcon = new JLabel("\u2714");
        statusIcon.setFont(new Font("SansSerif", Font.BOLD, 28));
        statusIcon.setForeground(TEXT_COLOR);

        statusText = new JLabel("SYSTEM SECURE");
        statusText.setFont(new Font("SansSerif", Font.BOLD, 20));
        statusText.setForeground(TEXT_COLOR);

        topRow.add(statusIcon);
        topRow.add(statusText);
        add(topRow, BorderLayout.CENTER);

        // Bottom row: detail message
        detailText = new JLabel("All decoy files are intact.", SwingConstants.CENTER);
        detailText.setFont(new Font("SansSerif", Font.PLAIN, 13));
        detailText.setForeground(new Color(255, 255, 255, 200));
        add(detailText, BorderLayout.SOUTH);
    }

    // ── State Transitions ───────────────────────────────────────────

    /**
     * Switches the panel to the SAFE (green) state.
     */
    public void setSafe() {
        SwingUtilities.invokeLater(() -> {
            currentColor = COLOR_SAFE;
            setBackground(currentColor);
            statusIcon.setText("\u2714");
            statusText.setText("SYSTEM SECURE");
            detailText.setText("All decoy files are intact.");
            repaint();
        });
    }

    /**
     * Switches the panel to the ACTIVE monitoring state.
     */
    public void setActive() {
        SwingUtilities.invokeLater(() -> {
            currentColor = COLOR_ACTIVE;
            setBackground(currentColor);
            statusIcon.setText("\u25C9");
            statusText.setText("MONITORING ACTIVE");
            detailText.setText("Watching file system for threats...");
            repaint();
        });
    }

    /**
     * Switches the panel to the BREACH (red) state.
     *
     * @param alertMessage description of the breach
     */
    public void setBreach(String alertMessage) {
        SwingUtilities.invokeLater(() -> {
            currentColor = COLOR_BREACH;
            setBackground(currentColor);
            statusIcon.setText("\u26A0");
            statusText.setText("BREACH DETECTED");
            detailText.setText(alertMessage);
            repaint();
        });
    }

    /**
     * Paints a subtle gradient over the background for depth.
     */
    @Override
    protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

        Color lighter = currentColor.brighter();
        GradientPaint gp = new GradientPaint(
                0, 0, lighter,
                0, getHeight(), currentColor);
        g2.setPaint(gp);
        g2.fillRoundRect(0, 0, getWidth(), getHeight(), 16, 16);
        g2.dispose();

        // let children paint on top
        super.paintComponent(g);
    }
}
