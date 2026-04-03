package dpi;

import java.util.logging.*;

/**
 * Centralized logging utility for the DPI engine.
 *
 * Wraps java.util.logging.Logger to provide a consistent, configurable
 * logging interface across all DPI components.
 *
 * Usage:
 * DPILogger.info("Component", "message");
 * DPILogger.warning("Component", "something wrong");
 * DPILogger.setLevel(Level.FINE); // enable debug logging
 */
public final class DPILogger {

    private static final Logger LOGGER = Logger.getLogger("dpi");

    static {
        // Remove default handlers
        Logger rootLogger = Logger.getLogger("");
        for (Handler h : rootLogger.getHandlers()) {
            rootLogger.removeHandler(h);
        }

        // Custom console handler with compact format
        ConsoleHandler handler = new ConsoleHandler();
        handler.setLevel(Level.ALL);
        handler.setFormatter(new Formatter() {
            @Override
            public String format(LogRecord record) {
                String level = record.getLevel().getName();
                // Pad level to 7 chars for alignment
                String paddedLevel = String.format("%-7s", level);
                return String.format("[%s] %s%n", paddedLevel, record.getMessage());
            }
        });

        LOGGER.addHandler(handler);
        LOGGER.setUseParentHandlers(false);
        LOGGER.setLevel(Level.INFO); // Default level
    }

    private DPILogger() {
    } // Utility class

    // --- Configuration ---

    /** Set the global log level. */
    public static void setLevel(Level level) {
        LOGGER.setLevel(level);
        for (Handler h : LOGGER.getHandlers()) {
            h.setLevel(level);
        }
    }

    /** Parse a log level string (e.g., "FINE", "INFO", "WARNING"). */
    public static Level parseLevel(String levelStr) {
        try {
            return Level.parse(levelStr.toUpperCase());
        } catch (IllegalArgumentException e) {
            return Level.INFO;
        }
    }

    // --- Logging methods ---

    /** Log an informational message. */
    public static void info(String component, String message) {
        LOGGER.info("[" + component + "] " + message);
    }

    /** Log a warning message. */
    public static void warning(String component, String message) {
        LOGGER.warning("[" + component + "] " + message);
    }

    /** Log a severe/error message. */
    public static void severe(String component, String message) {
        LOGGER.severe("[" + component + "] " + message);
    }

    /** Log a debug/fine message (only visible at FINE level). */
    public static void fine(String component, String message) {
        LOGGER.fine("[" + component + "] " + message);
    }

    /** Log a configuration message. */
    public static void config(String component, String message) {
        LOGGER.config("[" + component + "] " + message);
    }

    /** Check if fine (debug) logging is enabled. */
    public static boolean isFineEnabled() {
        return LOGGER.isLoggable(Level.FINE);
    }

    /** Get the underlying java.util.logging.Logger (for advanced usage). */
    public static Logger getLogger() {
        return LOGGER;
    }
}
