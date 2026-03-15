package com.ransomshield;

import com.ransomshield.ui.DashboardFrame;

import javax.swing.*;

/**
 * RansomShield — Main Application Entry Point
 *
 * Launches the dark-themed Swing {@link DashboardFrame} for
 * ransomware monitoring and protection.
 */
public class App {

    public static void main(String[] args) {
        // Use system look-and-feel for a native appearance
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // Fall back to default L&F
        }

        // Launch the dashboard on the Event Dispatch Thread (Lambda)
        SwingUtilities.invokeLater(() -> {
            DashboardFrame dashboard = new DashboardFrame();
            dashboard.setVisible(true);
        });
    }
}
