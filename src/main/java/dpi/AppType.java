package dpi;

/**
 * Application types detected by the DPI engine.
 * Maps SNI/domain patterns to known applications.
 */
public enum AppType {
    UNKNOWN("Unknown"),
    HTTP("HTTP"),
    HTTPS("HTTPS"),
    DNS("DNS"),
    TLS("TLS"),
    QUIC("QUIC"),
    GOOGLE("Google"),
    FACEBOOK("Facebook"),
    YOUTUBE("YouTube"),
    TWITTER("Twitter/X"),
    INSTAGRAM("Instagram"),
    NETFLIX("Netflix"),
    AMAZON("Amazon"),
    MICROSOFT("Microsoft"),
    APPLE("Apple"),
    WHATSAPP("WhatsApp"),
    TELEGRAM("Telegram"),
    TIKTOK("TikTok"),
    SPOTIFY("Spotify"),
    ZOOM("Zoom"),
    DISCORD("Discord"),
    GITHUB("GitHub"),
    CLOUDFLARE("Cloudflare");

    private final String displayName;

    AppType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    @Override
    public String toString() {
        return displayName;
    }

    /**
     * Look up AppType by display name string.
     */
    public static AppType fromString(String name) {
        for (AppType type : values()) {
            if (type.displayName.equalsIgnoreCase(name)) {
                return type;
            }
        }
        return UNKNOWN;
    }

    /**
     * Map an SNI/domain name to an application type.
     * Uses substring matching against known domain patterns.
     */
    public static AppType sniToAppType(String sni) {
        if (sni == null || sni.isEmpty())
            return UNKNOWN;

        String lower = sni.toLowerCase();

        // YouTube (check before Google since YouTube is owned by Google)
        if (lower.contains("youtube") || lower.contains("ytimg") ||
                lower.contains("youtu.be") || lower.contains("yt3.ggpht")) {
            return YOUTUBE;
        }

        // Google
        if (lower.contains("google") || lower.contains("gstatic") ||
                lower.contains("googleapis") || lower.contains("ggpht") ||
                lower.contains("gvt1")) {
            return GOOGLE;
        }

        // Instagram (check before Facebook since Instagram is owned by Meta)
        if (lower.contains("instagram") || lower.contains("cdninstagram")) {
            return INSTAGRAM;
        }

        // WhatsApp (check before Facebook since WhatsApp is owned by Meta)
        if (lower.contains("whatsapp") || lower.contains("wa.me")) {
            return WHATSAPP;
        }

        // Facebook/Meta
        if (lower.contains("facebook") || lower.contains("fbcdn") ||
                lower.contains("fb.com") || lower.contains("fbsbx") ||
                lower.contains("meta.com")) {
            return FACEBOOK;
        }

        // Netflix (check BEFORE Twitter — "netflix.com" contains "x.com")
        if (lower.contains("netflix") || lower.contains("nflxvideo") ||
                lower.contains("nflximg")) {
            return NETFLIX;
        }

        // Amazon
        if (lower.contains("amazon") || lower.contains("amazonaws") ||
                lower.contains("cloudfront") || lower.contains("aws")) {
            return AMAZON;
        }

        // Microsoft (check BEFORE Twitter — "microsoft.com" contains "t.co")
        if (lower.contains("microsoft") || lower.contains("msn.com") ||
                lower.contains("office") || lower.contains("azure") ||
                lower.contains("live.com") || lower.contains("outlook") ||
                lower.contains("bing")) {
            return MICROSOFT;
        }

        // Twitter/X (after Netflix/Microsoft to avoid false positives)
        if (lower.contains("twitter") || lower.contains("twimg") ||
                lower.endsWith("x.com") || lower.contains(".x.com") ||
                lower.endsWith("t.co") || lower.contains(".t.co")) {
            return TWITTER;
        }

        // Apple
        if (lower.contains("apple") || lower.contains("icloud") ||
                lower.contains("mzstatic") || lower.contains("itunes")) {
            return APPLE;
        }

        // Telegram
        if (lower.contains("telegram") || lower.contains("t.me")) {
            return TELEGRAM;
        }

        // TikTok
        if (lower.contains("tiktok") || lower.contains("tiktokcdn") ||
                lower.contains("musical.ly") || lower.contains("bytedance")) {
            return TIKTOK;
        }

        // Spotify
        if (lower.contains("spotify") || lower.contains("scdn.co")) {
            return SPOTIFY;
        }

        // Zoom
        if (lower.contains("zoom")) {
            return ZOOM;
        }

        // Discord
        if (lower.contains("discord") || lower.contains("discordapp")) {
            return DISCORD;
        }

        // GitHub
        if (lower.contains("github") || lower.contains("githubusercontent")) {
            return GITHUB;
        }

        // Cloudflare
        if (lower.contains("cloudflare") || lower.contains("cf-")) {
            return CLOUDFLARE;
        }

        // If SNI is present but not recognized, still mark as HTTPS
        return HTTPS;
    }
}
