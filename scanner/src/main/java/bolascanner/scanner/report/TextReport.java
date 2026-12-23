package bolascanner.scanner.report;

import bolascanner.scanner.check.Verdict;
import bolascanner.scanner.plan.Untested;
import bolascanner.scanner.run.CheckResult;
import bolascanner.scanner.run.Observation;
import java.io.PrintStream;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Human-readable output, grouped by resource. */
public final class TextReport {

    private final PrintStream out;

    public TextReport(PrintStream out) {
        this.out = out;
    }

    public void print(ScanReport report) {
        out.println("BOLA scan of " + report.target());
        out.println("spec:   " + report.spec());
        out.println("users:  " + report.owner() + " (owner), " + report.other() + " (other), plus anonymous");
        out.println("writes: " + (report.writesAllowed() ? "allowed" : "off (use --allow-writes to test PUT/PATCH/DELETE)"));

        Map<String, List<CheckResult>> byResource = new LinkedHashMap<>();
        for (CheckResult r : report.results()) {
            byResource.computeIfAbsent(r.resource(), k -> new java.util.ArrayList<>()).add(r);
        }
        int width = report.results().stream().mapToInt(r -> r.endpoint().length()).max().orElse(20);

        for (Map.Entry<String, List<CheckResult>> entry : byResource.entrySet()) {
            out.println();
            out.println(entry.getKey());
            for (CheckResult r : entry.getValue()) {
                Verdict v = r.classification().verdict();
                out.printf("  %-9s %-" + width + "s  %s%n", "[" + v + "]", r.endpoint(), observations(r));
                if (v != Verdict.SAFE) {
                    out.println("            why:      " + r.classification().reason());
                    if (r.evidence() != null) {
                        out.println("            evidence: " + r.evidence());
                    }
                    if (r.proof() != null) {
                        out.println("            proof:    " + r.proof());
                    }
                }
            }
        }

        if (!report.untested().isEmpty()) {
            out.println();
            out.println("Not tested");
            int w = report.untested().stream().mapToInt(u -> u.endpoint().length()).max().orElse(20);
            for (Untested u : report.untested()) {
                out.printf("  %-" + w + "s  %s%n", u.endpoint(), u.reason());
            }
        }

        ScanReport.Summary s = report.summary();
        out.println();
        out.printf("%d check(s): %d leak(s), %d to review, %d invalid, %d safe; %d endpoint(s) not tested%n",
                s.checks(), s.leaks(), s.review(), s.invalid(), s.safe(), s.untested());
    }

    private static String observations(CheckResult r) {
        return obs(r.owner()) + "  " + obs(r.other()) + "  " + obs(r.anonymous());
    }

    private static String obs(Observation o) {
        String mark = switch (o.access()) {
            case GRANTED -> "✓";
            case DENIED -> "✗";
        };
        return o.identity() + " " + mark + " " + o.status();
    }
}
