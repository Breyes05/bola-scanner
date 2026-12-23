package bolascanner.scanner.report;

import bolascanner.scanner.check.Verdict;
import bolascanner.scanner.plan.Untested;
import bolascanner.scanner.run.CheckResult;
import bolascanner.scanner.run.ScanResult;
import java.util.List;

/** Everything a report needs. Serialized as-is for --json. */
public record ScanReport(
        String tool,
        String version,
        String startedAt,
        String target,
        String spec,
        String owner,
        String other,
        boolean writesAllowed,
        Summary summary,
        List<CheckResult> results,
        List<Untested> untested) {

    public record Summary(int checks, long leaks, long review, long invalid, long safe, int untested) {
    }

    public static ScanReport of(String version, String startedAt, String target, String spec, String owner,
            String other, boolean writesAllowed, ScanResult result) {
        Summary summary = new Summary(result.results().size(), result.count(Verdict.LEAK),
                result.count(Verdict.REVIEW), result.count(Verdict.INVALID), result.count(Verdict.SAFE),
                result.untested().size());
        return new ScanReport("bola-scanner", version, startedAt, target, spec, owner, other, writesAllowed,
                summary, result.results(), result.untested());
    }
}
