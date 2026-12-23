package bolascanner.scanner.run;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import bolascanner.scanner.auth.Identity;
import bolascanner.scanner.config.ConfigLoader;
import bolascanner.scanner.check.Verdict;
import bolascanner.scanner.http.ApiClient;
import bolascanner.scanner.plan.ResourceInference;
import bolascanner.scanner.plan.Untested;
import bolascanner.scanner.spec.ApiSpec;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ScanRunnerTest {

    private FakeApi api;

    @BeforeEach
    void start() throws Exception {
        api = new FakeApi();
    }

    @AfterEach
    void stop() {
        api.close();
    }

    private ScanResult scan(boolean allowWrites) throws Exception {
        return scan(allowWrites, "");
    }

    private ScanResult scan(boolean allowWrites, String configYaml) throws Exception {
        ApiSpec spec = ApiSpec.parse(FakeApi.SPEC);
        return new ScanRunner(new ApiClient(api.baseUrl()),
                Identity.basic(Identity.Role.OWNER, "alice", "a"),
                Identity.basic(Identity.Role.OTHER, "bob", "b"),
                allowWrites, msg -> { })
                .run(new ResourceInference(spec, new ConfigLoader().parse(configYaml, "test")).plan());
    }

    private static Verdict verdict(ScanResult result, String resource, String endpoint) {
        return result.results().stream()
                .filter(r -> r.resource().equals(resource) && r.endpoint().equals(endpoint))
                .map(r -> r.classification().verdict())
                .findFirst().orElseThrow(() -> new AssertionError("no result for " + resource + " " + endpoint
                        + "; untested: " + result.untested()));
    }

    private static Map<String, Verdict> verdicts(ScanResult result) {
        Map<String, Verdict> map = new TreeMap<>();
        result.results().forEach(r -> map.put(r.endpoint(), r.classification().verdict()));
        return map;
    }

    @Test
    void correctApiIsAllSafe() throws Exception {
        ScanResult result = scan(true);
        assertEquals(Map.of(
                "GET /things", Verdict.SAFE,
                "GET /things/{id}", Verdict.SAFE,
                "PUT /things/{id}", Verdict.SAFE,
                "DELETE /things/{id}", Verdict.SAFE), verdicts(result));
        assertTrue(result.untested().isEmpty(), result.untested().toString());
    }

    @Test
    void eachFlawIsFoundWithoutFlaggingItsNeighbours() throws Exception {
        api.readIgnoresOwner = true;
        api.deleteIgnoresOwner = true;
        Map<String, Verdict> v = verdicts(scan(true));
        assertEquals(Verdict.LEAK, v.get("GET /things/{id}"));
        assertEquals(Verdict.LEAK, v.get("DELETE /things/{id}"));
        assertEquals(Verdict.SAFE, v.get("PUT /things/{id}"));
        assertEquals(Verdict.SAFE, v.get("GET /things"));
    }

    @Test
    void listLeakIsFound() throws Exception {
        api.listIgnoresOwner = true;
        assertEquals(Verdict.LEAK, verdicts(scan(false)).get("GET /things"));
    }

    @Test
    void errorsReturnedAs200AreNotMistakenForLeaks() throws Exception {
        api.errorsAs200 = true;
        Map<String, Verdict> v = verdicts(scan(true));
        assertEquals(Verdict.SAFE, v.get("GET /things/{id}"));
        assertEquals(Verdict.SAFE, v.get("PUT /things/{id}"));
        assertEquals(Verdict.SAFE, v.get("DELETE /things/{id}"));
    }

    @Test
    void writeThatClaimsFailureButSucceededIsALeak() throws Exception {
        api.updateIgnoresOwner = true;
        api.updateLiesAboutStatus = true;
        ScanResult result = scan(true);
        CheckResult put = result.results().stream().filter(r -> r.endpoint().equals("PUT /things/{id}")).findFirst().orElseThrow();
        assertEquals(Verdict.LEAK, put.classification().verdict());
        assertEquals(403, put.other().status(), "the API said no...");
        assertNotNull(put.proof(), "...but the owner's follow-up GET showed bob's change");
        assertTrue(put.proof().contains("-u bob") && put.proof().contains("-X PUT"), put.proof());
    }

    @Test
    void publicReadIsFlaggedForReviewNotAsALeak() throws Exception {
        api.readIsPublic = true;
        assertEquals(Verdict.REVIEW, verdicts(scan(false)).get("GET /things/{id}"));
    }

    @Test
    void writesAreOffByDefaultAndReportedAsUntested() throws Exception {
        api.deleteIgnoresOwner = true;
        ScanResult result = scan(false);
        assertTrue(!verdicts(result).containsKey("DELETE /things/{id}"));
        assertTrue(result.untested().stream().map(Untested::endpoint).toList()
                .containsAll(java.util.List.of("PUT /things/{id}", "DELETE /things/{id}")));
    }

    @Test
    void idInTheQueryString() throws Exception {
        String config = "resources: {things: {endpoints: [\"GET /lookup?thingId={id}\"]}}";
        assertEquals(Verdict.SAFE, verdict(scan(false, config), "things", "GET /lookup?thingId={id}"));
        api.lookupIgnoresOwner = true;
        assertEquals(Verdict.LEAK, verdict(scan(false, config), "things", "GET /lookup?thingId={id}"));
    }

    @Test
    void idPatternExtractsTheIdFromALink() throws Exception {
        api.idOnlyInLink = true;
        api.readIgnoresOwner = true;
        String config = "resources: {things: {id: $.link, idPattern: 'thingId=(\\d+)'}}";
        assertEquals(Verdict.LEAK, verdict(scan(false, config), "things", "GET /things/{id}"));
    }

    @Test
    void existingObjectsAreFoundAndTestedForReadsOnly() throws Exception {
        api.seed("alice", "alice-private-thing-name");
        api.readIgnoresOwner = true;
        api.deleteIgnoresOwner = true;
        String config = """
                resources:
                  mine:
                    existing: {request: GET /things, id: "$[0].id", marker: "$[0].name"}
                    endpoints:
                      - GET /things/{id}
                      - DELETE /things/{id}
                """;
        ScanResult result = scan(true, config);
        assertEquals(Verdict.LEAK, verdict(result, "mine", "GET /things/{id}"));
        // The owner's real object must never be deleted: writes are skipped for existing objects.
        assertTrue(result.untested().stream().anyMatch(u -> u.endpoint().equals("DELETE /things/{id}")
                && u.reason().contains("existing objects")), result.untested().toString());
    }

    @Test
    void existingObjectWithAShortMarkerIsRefused() throws Exception {
        api.seed("alice", "abc");
        String config = "resources: {mine: {existing: {request: GET /things, id: \"$[0].id\", marker: \"$[0].name\"}, "
                + "endpoints: [\"GET /things/{id}\"]}}";
        ScanResult result = scan(false, config);
        assertTrue(result.untested().stream().anyMatch(u -> u.reason().contains("too short")), result.untested().toString());
    }

    @Test
    void sharedResourcesExpectOtherUsersButNotAnonymous() throws Exception {
        api.readIgnoresOwner = true;
        api.listIgnoresOwner = true;
        String config = "resources: {things: {shared: true}}";
        ScanResult result = scan(false, config);
        assertEquals(Verdict.SAFE, verdict(result, "things", "GET /things/{id}"));
        assertEquals(Verdict.SAFE, verdict(result, "things", "GET /things"));

        api.readIsPublic = true;
        assertEquals(Verdict.LEAK, verdict(scan(false, config), "things", "GET /things/{id}"));
    }

    @Test
    void idCanComeFromTheLocationHeader() throws Exception {
        api.idOnlyInLocation = true;
        api.readIgnoresOwner = true;
        assertEquals(Verdict.LEAK, verdicts(scan(false)).get("GET /things/{id}"));
    }
}
