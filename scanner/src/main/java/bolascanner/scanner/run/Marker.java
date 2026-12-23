package bolascanner.scanner.run;

import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * A unique string planted in each object the scanner creates. "Sees it" means "the response contains
 * it", which is stronger evidence than a status code. Short enough for most maxLength limits.
 */
public final class Marker {

    public static final String PREFIX = "bola-";
    public static final int LENGTH = PREFIX.length() + 12;

    private static final SecureRandom RANDOM = new SecureRandom();

    private Marker() {
    }

    public static String next() {
        byte[] bytes = new byte[6];
        RANDOM.nextBytes(bytes);
        return PREFIX + HexFormat.of().formatHex(bytes);
    }
}
