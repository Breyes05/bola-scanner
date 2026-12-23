package bolascanner.scanner.check;

public enum Verdict {
    /** Another user or an anonymous caller could read or change the owner's object. */
    LEAK,
    /** Only the owner could. */
    SAFE,
    /** Everyone could read it. Might be intentionally public, might be missing auth: a human decides. */
    REVIEW,
    /** The owner couldn't do it either, so this test proves nothing. */
    INVALID
}
