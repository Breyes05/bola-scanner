package bolascanner.scanner.run;

import bolascanner.scanner.check.Verdict;
import bolascanner.scanner.plan.Untested;
import java.util.List;

public record ScanResult(List<CheckResult> results, List<Untested> untested) {

    public ScanResult {
        results = List.copyOf(results);
        untested = List.copyOf(untested);
    }

    public long count(Verdict verdict) {
        return results.stream().filter(r -> r.classification().verdict() == verdict).count();
    }
}
