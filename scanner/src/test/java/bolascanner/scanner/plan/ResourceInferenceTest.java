package bolascanner.scanner.plan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import bolascanner.scanner.config.ConfigLoader;
import bolascanner.scanner.config.ScanConfig;
import bolascanner.scanner.spec.ApiSpec;
import bolascanner.scanner.spec.Endpoint;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class ResourceInferenceTest {

    /** The real spec springdoc generates for vulnerable-app. */
    private static ApiSpec vulnerableApp() {
        try {
            Path p = Path.of(ResourceInferenceTest.class.getResource("/vulnerable-app-openapi.json").toURI());
            return ApiSpec.load(p.toString());
        } catch (URISyntaxException e) {
            throw new RuntimeException(e);
        }
    }

    private static Map<String, Resource> byName(ScanPlan plan) {
        return plan.resources().stream().collect(Collectors.toMap(Resource::name, r -> r));
    }

    private static List<String> keys(List<Endpoint> endpoints) {
        return endpoints.stream().map(Endpoint::key).sorted().toList();
    }

    private static Map<String, String> untested(ScanPlan plan) {
        return plan.untested().stream().collect(Collectors.toMap(Untested::endpoint, Untested::reason));
    }

    @Test
    void infersFlatAndNestedResourcesFromConventions() {
        ScanPlan plan = new ResourceInference(vulnerableApp(), null).plan();
        Map<String, Resource> r = byName(plan);

        assertEquals(List.of("invoices", "projects", "projects/notes"), plan.resources().stream().map(Resource::name).toList());

        Resource invoices = r.get("invoices");
        assertEquals("POST /invoices", invoices.create().key());
        assertEquals(List.of("DELETE /invoices/{id}", "GET /invoices/{id}", "PUT /invoices/{id}"), keys(invoices.items()));
        assertEquals(List.of("GET /invoices"), keys(invoices.lists()));
        assertNull(invoices.parent());

        Resource notes = r.get("projects/notes");
        assertEquals(r.get("projects"), notes.parent());
        assertEquals(List.of("GET /projects/{projectId}/notes/{noteId}", "PATCH /projects/{projectId}/notes/{noteId}"),
                keys(notes.items()));
        assertEquals(List.of("GET /projects/{projectId}/notes"), keys(notes.lists()));

        // The login endpoint is a POST with no object paths: not a resource, and not reported.
        assertTrue(plan.resources().stream().noneMatch(x -> x.create().path().equals("/auth/login")));
    }

    @Test
    void reportsObjectEndpointsItCannotLink() {
        Map<String, String> untested = untested(new ResourceInference(vulnerableApp(), null).plan());
        assertTrue(untested.get("GET /safe/invoices/{id}").startsWith("no create operation linked"));
        assertTrue(untested.containsKey("DELETE /safe/invoices/{id}"));
        // GET /safe/invoices has no path parameter, so it's not an object endpoint and isn't listed.
        assertTrue(!untested.containsKey("GET /safe/invoices"));
    }

    @Test
    void configLinksExtraEndpointsAndSkips() {
        ScanConfig config = new ConfigLoader().parse("""
                resources:
                  invoices:
                    id: $.id
                    endpoints:
                      - GET /safe/invoices
                      - GET /safe/invoices/{id}
                      - DELETE /safe/invoices/{id}
                skip: ["PUT /invoices/{id}"]
                """, "test");
        ScanPlan plan = new ResourceInference(vulnerableApp(), config).plan();
        Resource invoices = byName(plan).get("invoices");

        assertEquals("$.id", invoices.idPath());
        assertTrue(keys(invoices.items()).contains("GET /safe/invoices/{id}"));
        assertTrue(keys(invoices.lists()).contains("GET /safe/invoices"));
        assertTrue(!keys(invoices.items()).contains("PUT /invoices/{id}"));
        assertEquals("skipped in config", untested(plan).get("PUT /invoices/{id}"));
        assertTrue(untested(plan).get("PUT /safe/invoices/{id}").startsWith("no create operation linked"));
    }

    private static final String ORPHAN_SPEC = """
            openapi: 3.0.3
            info: {title: t, version: '1'}
            paths:
              /orgs/{orgId}/members:
                post: {responses: {'201': {description: ok}}}
              /orgs/{orgId}/members/{memberId}:
                get: {responses: {'200': {description: ok}}}
              /teams:
                post: {responses: {'201': {description: ok}}}
              /teams/{teamId}:
                get: {responses: {'200': {description: ok}}}
            """;

    @Test
    void childWithoutCreatableParentIsUntestedUntilConfigured() {
        ApiSpec spec = ApiSpec.parse(ORPHAN_SPEC);
        ScanPlan plan = new ResourceInference(spec, null).plan();
        assertTrue(untested(plan).get("GET /orgs/{orgId}/members/{memberId}").startsWith("needs a parent object"));

        // Telling the scanner that teams act as the parent makes it testable.
        ScanConfig config = new ConfigLoader().parse("resources: {orgs/members: {parent: teams}}", "test");
        ScanPlan fixed = new ResourceInference(spec, config).plan();
        assertEquals("teams", byName(fixed).get("orgs/members").parent().name());
        assertTrue(fixed.untested().isEmpty());
    }

    @Test
    void configErrorsAreReportedClearly() {
        ApiSpec spec = vulnerableApp();
        assertThrows(IllegalArgumentException.class, () -> new ResourceInference(spec,
                new ConfigLoader().parse("resources: {invoices: {endpoints: [\"GET /nope/{id}\"]}}", "t")).plan());
        assertThrows(IllegalArgumentException.class, () -> new ResourceInference(spec,
                new ConfigLoader().parse("resources: {unknown: {id: $.id}}", "t")).plan());
        // A list endpoint can't be attached to a nested resource with the wrong number of parameters.
        assertThrows(IllegalArgumentException.class, () -> new ResourceInference(spec,
                new ConfigLoader().parse("resources: {projects/notes: {endpoints: [GET /invoices]}}", "t")).plan());
    }

    @Test
    void queryIdEndpointsSharedAndExistingResourcesFromConfig() {
        ScanConfig config = new ConfigLoader().parse("""
                resources:
                  invoices:
                    shared: true
                    idPattern: 'id=(\\d+)'
                    endpoints:
                      - GET /safe/invoices?id={id}
                  mine:
                    existing: {request: GET /safe/invoices, id: "$[0].id", marker: "$[0].description"}
                    endpoints:
                      - GET /safe/invoices/{id}
                """, "test");
        ScanPlan plan = new ResourceInference(vulnerableApp(), config).plan();
        Resource invoices = byName(plan).get("invoices");
        assertTrue(invoices.shared());
        assertEquals("id=(\\d+)", invoices.idPattern());
        assertTrue(keys(invoices.items()).contains("GET /safe/invoices?id={id}"), keys(invoices.items()).toString());

        Resource mine = byName(plan).get("mine");
        assertNull(mine.create());
        assertEquals("GET /safe/invoices", mine.existing().request());
        assertEquals(List.of("GET /safe/invoices/{id}"), keys(mine.items()));
    }

    @Test
    void newSettingsAreValidated() {
        ApiSpec spec = vulnerableApp();
        assertThrows(IllegalArgumentException.class, () -> new ResourceInference(spec, new ConfigLoader().parse(
                "resources: {x: {create: POST /invoices, existing: {request: GET /invoices, id: $.id, marker: $.m}}}", "t")).plan());
        assertThrows(IllegalArgumentException.class, () -> new ResourceInference(spec, new ConfigLoader().parse(
                "resources: {invoices: {idPattern: 'no-group'}}", "t")).plan());
        assertThrows(IllegalArgumentException.class, () -> new ResourceInference(spec, new ConfigLoader().parse(
                "resources: {invoices: {endpoints: [\"GET /invoices?x=1\"]}}", "t")).plan());
    }

    @Test
    void namesComeFromLiteralSegments() {
        assertEquals("projects/notes", ResourceInference.nameFor("/projects/{projectId}/notes"));
        assertEquals("api/v1/users", ResourceInference.nameFor("/api/v1/users"));
    }
}
