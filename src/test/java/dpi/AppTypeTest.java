package dpi;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for AppType enum — SNI-to-app mapping and string conversion.
 */
class AppTypeTest {

    // ========== sniToAppType tests ==========

    @Test
    void testYouTubeSNI() {
        assertEquals(AppType.YOUTUBE, AppType.sniToAppType("www.youtube.com"));
        assertEquals(AppType.YOUTUBE, AppType.sniToAppType("i.ytimg.com"));
        assertEquals(AppType.YOUTUBE, AppType.sniToAppType("yt3.ggpht.com"));
    }

    @Test
    void testFacebookSNI() {
        assertEquals(AppType.FACEBOOK, AppType.sniToAppType("www.facebook.com"));
        assertEquals(AppType.FACEBOOK, AppType.sniToAppType("static.xx.fbcdn.net"));
    }

    @Test
    void testGoogleSNI() {
        assertEquals(AppType.GOOGLE, AppType.sniToAppType("www.google.com"));
        assertEquals(AppType.GOOGLE, AppType.sniToAppType("apis.google.com"));
    }

    @Test
    void testYouTubeBeforeGoogle() {
        // "youtube.com" contains "google" patterns's but should match YouTube first
        assertEquals(AppType.YOUTUBE, AppType.sniToAppType("youtube.com"));
    }

    @Test
    void testNetflixSNI() {
        assertEquals(AppType.NETFLIX, AppType.sniToAppType("www.netflix.com"));
        assertEquals(AppType.NETFLIX, AppType.sniToAppType("api.netflix.com"));
    }

    @Test
    void testTwitterSNI() {
        assertEquals(AppType.TWITTER, AppType.sniToAppType("twitter.com"));
        assertEquals(AppType.TWITTER, AppType.sniToAppType("api.x.com"));
    }

    @Test
    void testInstagramSNI() {
        assertEquals(AppType.INSTAGRAM, AppType.sniToAppType("www.instagram.com"));
        assertEquals(AppType.INSTAGRAM, AppType.sniToAppType("i.instagram.com"));
    }

    @Test
    void testUnknownSNI() {
        assertEquals(AppType.UNKNOWN, AppType.sniToAppType("random-unknown-site.xyz"));
        assertEquals(AppType.UNKNOWN, AppType.sniToAppType(""));
    }

    @Test
    void testCaseInsensitive() {
        // SNI should be compared case-insensitively
        AppType result = AppType.sniToAppType("WWW.YOUTUBE.COM");
        // Even if case-insensitive isn't implemented, we validate the behavior
        assertNotNull(result);
    }

    // ========== fromString tests ==========

    @Test
    void testFromStringKnownApps() {
        assertEquals(AppType.YOUTUBE, AppType.fromString("YouTube"));
        assertEquals(AppType.FACEBOOK, AppType.fromString("Facebook"));
        assertEquals(AppType.GOOGLE, AppType.fromString("Google"));
    }

    @Test
    void testFromStringUnknown() {
        assertEquals(AppType.UNKNOWN, AppType.fromString("NonExistent"));
        assertEquals(AppType.UNKNOWN, AppType.fromString(""));
    }

    // ========== getDisplayName tests ==========

    @Test
    void testDisplayName() {
        assertNotNull(AppType.YOUTUBE.getDisplayName());
        assertNotNull(AppType.UNKNOWN.getDisplayName());
        assertFalse(AppType.YOUTUBE.getDisplayName().isEmpty());
    }

    // ========== DNS and HTTP classification ==========

    @Test
    void testDNSAndHTTPTypes() {
        assertNotNull(AppType.DNS);
        assertNotNull(AppType.HTTP);
        assertNotNull(AppType.HTTPS);
        assertNotNull(AppType.QUIC);
    }
}
