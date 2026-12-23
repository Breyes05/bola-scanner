package bolascanner.scanner.check;

/**
 * What one identity managed to do to the owner's object. For reads: did the response contain the
 * marker? For writes: did the owner see the change afterwards?
 */
public enum Access {
    GRANTED,
    DENIED;

    /**
     * Counts as GRANTED only when the body contains the marker. The status code alone isn't trusted:
     * some APIs answer 200 with an error message, and some leak data in a 500 page.
     */
    public static Access ofBody(String responseBody, String marker) {
        if (marker == null || marker.isBlank()) {
            throw new IllegalArgumentException("marker must not be blank");
        }
        return responseBody != null && responseBody.contains(marker) ? GRANTED : DENIED;
    }
}
