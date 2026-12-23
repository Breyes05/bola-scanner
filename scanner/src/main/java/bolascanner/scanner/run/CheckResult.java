package bolascanner.scanner.run;

import bolascanner.scanner.check.CheckKind;
import bolascanner.scanner.check.Classification;

/**
 * One endpoint tested three ways.
 *
 * @param proof    curl command that reproduces the finding (null when SAFE)
 * @param evidence how the finding was confirmed, in words
 */
public record CheckResult(
        String resource,
        CheckKind kind,
        String endpoint,
        Observation owner,
        Observation other,
        Observation anonymous,
        Classification classification,
        String proof,
        String evidence) {
}
