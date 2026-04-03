package dpi;

import java.nio.ByteOrder;

/**
 * Platform-specific utilities for cross-platform compatibility.
 * Provides portable byte-order conversion functions.
 * 
 * Port of platform.h
 * 
 * In C++, these are inline functions in the PortableNet namespace.
 * Java has ByteOrder built-in, but we port these for completeness.
 */
public final class Platform {

    private Platform() {
    } // Utility class, no instances

    /** Swap bytes of a 16-bit value. */
    public static int swapBytes16(int value) {
        value &= 0xFFFF;
        return ((value & 0xFF00) >> 8) | ((value & 0x00FF) << 8);
    }

    /** Swap bytes of a 32-bit value. */
    public static int swapBytes32(int value) {
        return ((value & 0xFF000000) >>> 24) |
                ((value & 0x00FF0000) >>> 8) |
                ((value & 0x0000FF00) << 8) |
                ((value & 0x000000FF) << 24);
    }

    /** Check system endianness at runtime. */
    public static boolean isLittleEndian() {
        return ByteOrder.nativeOrder() == ByteOrder.LITTLE_ENDIAN;
    }

    /**
     * Network to host byte order (16-bit).
     * Network byte order is always big-endian.
     */
    public static int netToHost16(int netValue) {
        if (isLittleEndian()) {
            return swapBytes16(netValue);
        }
        return netValue & 0xFFFF;
    }

    /**
     * Network to host byte order (32-bit).
     */
    public static int netToHost32(int netValue) {
        if (isLittleEndian()) {
            return swapBytes32(netValue);
        }
        return netValue;
    }

    /** Host to network byte order (16-bit). Same operation as netToHost. */
    public static int hostToNet16(int hostValue) {
        return netToHost16(hostValue);
    }

    /** Host to network byte order (32-bit). Same operation as netToHost. */
    public static int hostToNet32(int hostValue) {
        return netToHost32(hostValue);
    }
}
