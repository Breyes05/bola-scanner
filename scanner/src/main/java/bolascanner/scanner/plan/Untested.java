package bolascanner.scanner.plan;

/** An endpoint the scanner did not test, and why. Reported so the coverage is honest. */
public record Untested(String endpoint, String reason) {
}
