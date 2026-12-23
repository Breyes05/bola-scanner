package bolascanner.scanner.plan;

import java.util.List;

/** What will be tested: resources ordered parents first, and what can't be tested. */
public record ScanPlan(List<Resource> resources, List<Untested> untested) {

    public ScanPlan {
        resources = List.copyOf(resources);
        untested = List.copyOf(untested);
    }
}
