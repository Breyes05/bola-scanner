package bolascanner.scanner.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import bolascanner.scanner.check.Access;
import bolascanner.scanner.check.CheckKind;
import bolascanner.scanner.check.Classification;
import bolascanner.scanner.check.Verdict;
import bolascanner.scanner.run.CheckResult;
import bolascanner.scanner.run.Observation;
import bolascanner.scanner.run.ScanResult;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;
import org.junit.jupiter.api.Test;

class SarifReportTest {

    private static CheckResult result(CheckKind kind, String endpoint, Verdict verdict) {
        Observation o = new Observation("x", "GET", "http://x", 200, Access.GRANTED);
        return new CheckResult("r", kind, endpoint, o, o, o, new Classification(verdict, "why"),
                verdict == Verdict.SAFE ? null : "curl -i -X GET -u bob 'http://x'", "evidence");
    }

    private static ScanReport report(CheckResult... results) {
        return ScanReport.of("1.0", "2026-01-01T00:00:00Z", "http://x", "spec.json", "alice", "bob", true,
                new ScanResult(List.of(results), List.of()));
    }

    @Test
    void onlyLeaksAndReviewsBecomeResults() {
        JsonNode sarif = new SarifReport().build(report(
                result(CheckKind.READ, "GET /a/{id}", Verdict.LEAK),
                result(CheckKind.DELETE, "DELETE /a/{id}", Verdict.SAFE),
                result(CheckKind.LIST, "GET /a", Verdict.REVIEW),
                result(CheckKind.UPDATE, "PUT /a/{id}", Verdict.INVALID)), "openapi.json", null);

        assertEquals("2.1.0", sarif.get("version").asText());
        JsonNode results = sarif.get("runs").get(0).get("results");
        assertEquals(2, results.size());
        assertEquals("bola/read", results.get(0).get("ruleId").asText());
        assertEquals("error", results.get(0).get("level").asText());
        assertEquals("bola/public-read", results.get(1).get("ruleId").asText());
        assertEquals("note", results.get(1).get("level").asText());
        assertTrue(results.get(0).get("message").get("text").asText().contains("curl"));
    }

    @Test
    void everyResultHasALocationAndAStableFingerprint() {
        SarifReport sarif = new SarifReport();
        JsonNode first = sarif.build(report(result(CheckKind.READ, "GET /a/{id}", Verdict.LEAK)), "api.json", null);
        JsonNode second = sarif.build(report(result(CheckKind.READ, "GET /a/{id}", Verdict.LEAK)), "api.json", null);
        JsonNode r = first.get("runs").get(0).get("results").get(0);
        assertEquals("api.json", r.at("/locations/0/physicalLocation/artifactLocation/uri").asText());
        assertEquals(r.get("partialFingerprints"), second.at("/runs/0/results/0/partialFingerprints"));
    }

    @Test
    void rulesCarryGitHubSeverityAndCwe() {
        JsonNode rules = new SarifReport().build(report(), null, null).at("/runs/0/tool/driver/rules");
        assertEquals(CheckKind.values().length + 1, rules.size());
        JsonNode read = rules.get(0);
        assertEquals("bola/read", read.get("id").asText());
        assertTrue(read.at("/properties/tags").toString().contains("cwe-639"));
        assertEquals("7.5", read.at("/properties/security-severity").asText());
    }

    @Test
    void findsTheEndpointLineInJsonAndYamlSpecs() {
        List<String> json = List.of("{", "  \"paths\": {", "    \"/a/{id}\": {", "      \"get\": {}");
        assertEquals(3, SarifReport.lineOf("GET /a/{id}", json));
        List<String> yaml = List.of("paths:", "  /a:", "    get: {}", "  /a/{id}:");
        assertEquals(4, SarifReport.lineOf("DELETE /a/{id}", yaml));
        assertEquals(1, SarifReport.lineOf("GET /missing", yaml));
    }
}
