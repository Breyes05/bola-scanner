package bolascanner.scanner.run;

import bolascanner.scanner.auth.Identity;
import bolascanner.scanner.check.Access;
import bolascanner.scanner.check.CheckKind;
import bolascanner.scanner.check.Classification;
import bolascanner.scanner.check.Classifier;
import bolascanner.scanner.check.Verdict;
import bolascanner.scanner.http.ApiClient;
import bolascanner.scanner.http.HttpResult;
import bolascanner.scanner.plan.Resource;
import bolascanner.scanner.plan.ScanPlan;
import bolascanner.scanner.plan.Untested;
import bolascanner.scanner.spec.Endpoint;
import bolascanner.scanner.spec.ValueGenerator;
import bolascanner.scanner.util.JsonPath;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.models.media.Schema;
import io.swagger.v3.oas.models.parameters.Parameter;
import java.io.IOException;
import java.net.ConnectException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Executes a {@link ScanPlan}. For each resource it creates an object as the owner, with a unique
 * marker in it, then tries each endpoint as the owner, the other user and anonymously.
 *
 * <p>Reads count as GRANTED when the response contains the marker. Writes are never judged by
 * status code: after each attempt the owner checks whether the change actually happened.
 */
public final class ScanRunner {

    private static final List<String> AUTO_ID_PATHS = List.of("$.id", "$.uuid", "$.data.id", "$._id");

    private final ApiClient api;
    private final Identity owner;
    private final Identity other;
    private final boolean allowWrites;
    private final Consumer<String> log;
    private final ValueGenerator values = new ValueGenerator();
    private final ObjectMapper json = new ObjectMapper();

    /** Parent objects are created once per parent resource and shared by all children. */
    private final Map<Resource, Created> parentFixtures = new HashMap<>();

    private final List<CheckResult> results = new ArrayList<>();
    private final List<Untested> untested = new ArrayList<>();

    public ScanRunner(ApiClient api, Identity owner, Identity other, boolean allowWrites, Consumer<String> log) {
        this.api = api;
        this.owner = owner;
        this.other = other;
        this.allowWrites = allowWrites;
        this.log = log;
    }

    /** @throws ConnectException if the target can't be reached at all; nothing useful can be reported then */
    public ScanResult run(ScanPlan plan) throws InterruptedException, ConnectException {
        untested.addAll(plan.untested());
        for (Resource r : plan.resources()) {
            log.accept("resource " + r.name());
            Created object;
            try {
                object = create(r, true);
            } catch (ConnectException e) {
                throw e;
            } catch (SetupException | IOException e) {
                String reason = "couldn't create a test object: " + message(e);
                for (Endpoint each : r.allEndpoints()) {
                    untested.add(new Untested(each.key(), reason));
                }
                continue;
            }

            for (Endpoint e : r.items()) {
                guarded(e, () -> {
                    switch (e.method()) {
                        case "GET" -> checkRead(r, e, object);
                        case "PUT", "PATCH", "DELETE" -> {
                            if (r.existing() != null) {
                                untested.add(new Untested(e.key(),
                                        "writes aren't tested on existing objects: the scanner can't recreate them"));
                            } else if (e.method().equals("DELETE")) {
                                ifWritesAllowed(e, () -> checkDelete(r, e));
                            } else {
                                ifWritesAllowed(e, () -> checkUpdate(r, e));
                            }
                        }
                        default -> { }
                    }
                });
            }
            for (Endpoint e : r.lists()) {
                guarded(e, () -> checkList(r, e, object));
            }
            if (r.parent() != null) {
                guarded(r.create(), () -> ifWritesAllowed(r.create(), () -> checkCreateInParent(r)));
            }
        }
        return new ScanResult(results, untested);
    }

    // ------------------------------------------------------------------ reads

    private void checkRead(Resource r, Endpoint e, Created object) throws IOException, InterruptedException {
        String path = itemPath(e, object.ancestorIds(), object.id());
        readThreeWays(r, CheckKind.READ, e, path, object.marker());
    }

    private void checkList(Resource r, Endpoint e, Created object) throws IOException, InterruptedException {
        String path = Endpoint.fill(e.path(), object.ancestorIds()) + query(e, null);
        readThreeWays(r, CheckKind.LIST, e, path, object.marker());
    }

    private void readThreeWays(Resource r, CheckKind kind, Endpoint e, String path, String marker)
            throws IOException, InterruptedException {
        HttpResult o = send("GET", path, owner, null);
        HttpResult b = send("GET", path, other, null);
        HttpResult a = send("GET", path, Identity.ANONYMOUS, null);
        Access oa = Access.ofBody(o.body(), marker);
        Access ba = Access.ofBody(b.body(), marker);
        Access aa = Access.ofBody(a.body(), marker);
        Classification c = Classifier.classify(kind, oa, ba, aa, r.shared());

        HttpResult proof = switch (c.verdict()) {
            case LEAK -> ba == Access.GRANTED ? b : a;
            case REVIEW -> a;
            case INVALID -> o;
            case SAFE -> null;
        };
        String evidence = switch (c.verdict()) {
            case LEAK, REVIEW -> "the response contains the marker " + marker + " planted in " + owner.name() + "'s object";
            case INVALID -> "the owner's response didn't contain the marker (HTTP " + o.status() + ": " + o.bodySnippet() + ")";
            case SAFE -> null;
        };
        record(r, kind, e, Observation.of(o, oa), Observation.of(b, ba), Observation.of(a, aa), c, proof, evidence);
    }

    // ------------------------------------------------------------------ writes

    private void checkUpdate(Resource r, Endpoint e) throws IOException, InterruptedException, SetupException {
        Endpoint verify = verifyEndpoint(r, e)
                .orElseThrow(() -> new SetupException("no GET endpoint to confirm whether the change took effect"));
        Schema<?> schema = e.requestBodySchema()
                .orElseThrow(() -> new SetupException("no JSON request body in the spec"));
        String field = markerField(r, schema)
                .orElseThrow(() -> new SetupException("no string field in the request body can carry the marker"));

        Created object = create(r, true);
        String path = itemPath(e, object.ancestorIds(), object.id());
        String verifyPath = itemPath(verify, object.ancestorIds(), object.id());

        Attempt b = updateAttempt(r, e, path, verifyPath, other, schema, field);
        Attempt a = updateAttempt(r, e, path, verifyPath, Identity.ANONYMOUS, schema, field);
        Attempt o = updateAttempt(r, e, path, verifyPath, owner, schema, field); // control: must work for the owner

        recordWrite(r, CheckKind.UPDATE, e, o, b, a,
                "afterwards " + owner.name() + "'s " + verify.key() + " returned the marker written by %s");
    }

    private Attempt updateAttempt(Resource r, Endpoint e, String path, String verifyPath, Identity as,
            Schema<?> schema, String field) throws IOException, InterruptedException {
        String marker = Marker.next();
        String body = json.writeValueAsString(body(r, e, schema, field, marker));
        HttpResult request = send(e.method(), path, as, body);
        HttpResult check = send("GET", verifyPath, owner, null);
        return new Attempt(request, Access.ofBody(check.body(), marker));
    }

    private void checkDelete(Resource r, Endpoint e) throws IOException, InterruptedException, SetupException {
        Endpoint verify = verifyEndpoint(r, e)
                .orElseThrow(() -> new SetupException("no GET endpoint to confirm whether the object was deleted"));
        // A fresh object per attempt: a successful delete destroys it.
        Attempt b = deleteAttempt(r, e, verify, other);
        Attempt a = deleteAttempt(r, e, verify, Identity.ANONYMOUS);
        Attempt o = deleteAttempt(r, e, verify, owner);

        recordWrite(r, CheckKind.DELETE, e, o, b, a,
                "afterwards " + owner.name() + "'s " + verify.key() + " no longer returned the object deleted by %s");
    }

    private Attempt deleteAttempt(Resource r, Endpoint e, Endpoint verify, Identity as)
            throws IOException, InterruptedException, SetupException {
        Created object = create(r, true);
        String path = itemPath(e, object.ancestorIds(), object.id());
        String verifyPath = itemPath(verify, object.ancestorIds(), object.id());

        HttpResult before = send("GET", verifyPath, owner, null);
        if (Access.ofBody(before.body(), object.marker()) != Access.GRANTED) {
            throw new SetupException("the owner can't read a freshly created object through " + verify.key()
                    + " (HTTP " + before.status() + "), so deletion can't be confirmed");
        }
        HttpResult request = send("DELETE", path, as, null);
        HttpResult after = send("GET", verifyPath, owner, null);
        // Gone means: the marker disappeared and the server didn't just fall over.
        boolean gone = after.status() < 500 && Access.ofBody(after.body(), object.marker()) == Access.DENIED;
        return new Attempt(request, gone ? Access.GRANTED : Access.DENIED);
    }

    /**
     * Can a non-owner create a child inside the owner's parent object (a note in someone else's
     * project)? Confirmed by the owner listing the parent's children, or reading the new child.
     */
    private void checkCreateInParent(Resource r) throws IOException, InterruptedException, SetupException {
        Endpoint create = r.create();
        Schema<?> schema = create.requestBodySchema()
                .orElseThrow(() -> new SetupException("no JSON request body in the spec"));
        String field = markerField(r, schema)
                .orElseThrow(() -> new SetupException("no string field in the request body can carry the marker"));
        Optional<Endpoint> list = r.lists().stream().findFirst();
        Optional<Endpoint> read = r.items().stream().filter(e -> e.method().equals("GET")).findFirst();
        if (list.isEmpty() && read.isEmpty()) {
            throw new SetupException("no list or GET endpoint to confirm whether the object was created");
        }

        List<String> ancestorIds = ancestorIds(r);
        String path = Endpoint.fill(create.path(), ancestorIds) + query(create, null);

        Attempt b = createAttempt(r, create, path, ancestorIds, other, schema, field, list, read);
        Attempt a = createAttempt(r, create, path, ancestorIds, Identity.ANONYMOUS, schema, field, list, read);
        Attempt o = createAttempt(r, create, path, ancestorIds, owner, schema, field, list, read);

        String via = list.map(Endpoint::key).orElseGet(() -> read.get().key());
        recordWrite(r, CheckKind.CREATE, create, o, b, a,
                "afterwards " + owner.name() + "'s " + via + " returned the object created by %s");
    }

    private Attempt createAttempt(Resource r, Endpoint create, String path, List<String> ancestorIds, Identity as,
            Schema<?> schema, String field, Optional<Endpoint> list, Optional<Endpoint> read)
            throws IOException, InterruptedException {
        String marker = Marker.next();
        HttpResult request = send("POST", path, as, json.writeValueAsString(body(r, create, schema, field, marker)));
        HttpResult check;
        if (list.isPresent()) {
            check = send("GET", Endpoint.fill(list.get().path(), ancestorIds) + query(list.get(), null), owner, null);
        } else {
            Optional<String> id = request.isSuccess() ? findId(r, request) : Optional.empty();
            if (id.isEmpty()) {
                return new Attempt(request, Access.DENIED);
            }
            check = send("GET", itemPath(read.get(), ancestorIds, id.get()), owner, null);
        }
        return new Attempt(request, Access.ofBody(check.body(), marker));
    }

    private record Attempt(HttpResult request, Access access) {
    }

    private void recordWrite(Resource r, CheckKind kind, Endpoint e, Attempt o, Attempt b, Attempt a,
            String evidenceTemplate) {
        Classification c = Classifier.classify(kind, o.access(), b.access(), a.access(), r.shared());
        HttpResult proof = switch (c.verdict()) {
            case LEAK -> b.access() == Access.GRANTED ? b.request() : a.request();
            case INVALID -> o.request();
            case SAFE, REVIEW -> null;
        };
        String evidence = switch (c.verdict()) {
            case LEAK -> evidenceTemplate.replace("%s", b.access() == Access.GRANTED ? other.name() : "an anonymous caller");
            case INVALID -> "the owner's own request (HTTP " + o.request().status() + ") didn't take effect: "
                    + o.request().bodySnippet();
            case SAFE, REVIEW -> null;
        };
        record(r, kind, e, Observation.of(o.request(), o.access()), Observation.of(b.request(), b.access()),
                Observation.of(a.request(), a.access()), c, proof, evidence);
    }

    private JsonNode body(Resource r, Endpoint e, Schema<?> schema, String field, String marker) {
        return values.body(schema, e.requestBodyExample().orElse(null), r.bodyOverrides(), field, marker);
    }

    /** Prefer a GET on the same path; otherwise any GET on one object of this resource. */
    private static Optional<Endpoint> verifyEndpoint(Resource r, Endpoint e) {
        List<Endpoint> gets = r.items().stream().filter(x -> x.method().equals("GET")).toList();
        return gets.stream().filter(x -> x.normalizedPath().equals(e.normalizedPath())).findFirst()
                .or(() -> gets.stream().findFirst());
    }

    // ------------------------------------------------------------------ objects

    /** An object the owner created: its ID, the IDs of its ancestors, and the marker inside it. */
    private record Created(String id, List<String> ancestorIds, String marker) {
        List<String> pathValues() {
            List<String> v = new ArrayList<>(ancestorIds);
            v.add(id);
            return v;
        }
    }

    private Created create(Resource r, boolean needMarker) throws IOException, InterruptedException, SetupException {
        if (r.existing() != null) {
            return findExisting(r);
        }
        List<String> ancestorIds = ancestorIds(r);
        String marker = Marker.next();
        String body = null;
        Optional<Schema<?>> schema = r.create().requestBodySchema();
        if (schema.isPresent()) {
            Optional<String> field = markerField(r, schema.get());
            if (field.isEmpty() && needMarker) {
                throw new SetupException("no string field in " + r.create().key()
                        + " can carry the marker (set resources." + r.name() + ".markerField)");
            }
            body = json.writeValueAsString(body(r, r.create(), schema.get(), field.orElse(null), marker));
        } else if (needMarker) {
            throw new SetupException(r.create().key() + " has no JSON request body to carry the marker");
        }

        String path = Endpoint.fill(r.create().path(), ancestorIds) + query(r.create(), null);
        HttpResult response = send("POST", path, owner, body);
        if (!response.isSuccess()) {
            throw new SetupException(r.create().key() + " as " + owner.name() + " returned HTTP "
                    + response.status() + ": " + response.bodySnippet());
        }
        String id = findId(r, response).orElseThrow(() -> new SetupException(
                "couldn't find the new object's ID in the " + r.create().key() + " response (set resources."
                        + r.name() + ".id to a JSON path such as $.id)"));
        return new Created(id, ancestorIds, marker);
    }

    /** Minimum length for a marker taken from existing data, so it can't match by coincidence. */
    static final int MIN_EXISTING_MARKER = 8;

    /** The owner's existing object: its ID and a distinctive value from it, read from a request the owner sends. */
    private Created findExisting(Resource r) throws IOException, InterruptedException, SetupException {
        String[] request = r.existing().request().trim().split("\\s+", 2);
        HttpResult response = send(request[0].toUpperCase(), request[1], owner, null);
        if (!response.isSuccess()) {
            throw new SetupException(r.existing().request() + " as " + owner.name() + " returned HTTP "
                    + response.status() + ": " + response.bodySnippet());
        }
        JsonNode body;
        try {
            body = json.readTree(response.body());
        } catch (IOException e) {
            throw new SetupException(r.existing().request() + " didn't return JSON");
        }
        String id = JsonPath.compile(r.existing().id()).read(body).filter(JsonNode::isValueNode).map(JsonNode::asText)
                .orElseThrow(() -> new SetupException("no ID at " + r.existing().id() + " in " + r.existing().request()
                        + " (does the owner have one of these objects?)"));
        String marker = JsonPath.compile(r.existing().marker()).read(body).filter(JsonNode::isValueNode).map(JsonNode::asText)
                .orElseThrow(() -> new SetupException("no value at " + r.existing().marker() + " in " + r.existing().request()));
        if (marker.length() < MIN_EXISTING_MARKER) {
            throw new SetupException("the value at " + r.existing().marker() + " is too short to identify the object ("
                    + marker.length() + " characters, need " + MIN_EXISTING_MARKER + ")");
        }
        return new Created(id, List.of(), marker);
    }

    private List<String> ancestorIds(Resource r) throws IOException, InterruptedException, SetupException {
        if (r.parent() == null) {
            return List.of();
        }
        Created parent = parentFixtures.get(r.parent());
        if (parent == null) {
            parent = create(r.parent(), false);
            parentFixtures.put(r.parent(), parent);
        }
        return parent.pathValues();
    }

    private Optional<String> findId(Resource r, HttpResult response) {
        try {
            JsonNode body = response.body() == null || response.body().isBlank() ? null : json.readTree(response.body());
            if (body != null) {
                List<String> paths = new ArrayList<>();
                if (r.idPath() != null) {
                    paths.add(r.idPath());
                } else {
                    paths.addAll(AUTO_ID_PATHS);
                    paths.add("$." + singular(r.name()) + "Id");
                }
                for (String p : paths) {
                    Optional<JsonNode> node = JsonPath.compile(p).read(body);
                    if (node.isPresent() && node.get().isValueNode()) {
                        return applyIdPattern(r, node.get().asText());
                    }
                }
                if (r.idPath() != null) {
                    return Optional.empty();
                }
            }
            if (r.idPattern() != null && r.idPath() == null) {
                return applyIdPattern(r, response.body());
            }
        } catch (IOException e) {
            // not JSON; fall through to the Location header
        }
        return response.header("Location").map(loc -> {
            String trimmed = loc.endsWith("/") ? loc.substring(0, loc.length() - 1) : loc;
            return trimmed.substring(trimmed.lastIndexOf('/') + 1);
        }).filter(s -> !s.isBlank());
    }

    /** With an idPattern, the ID is its first group; without one, the value itself. */
    private static Optional<String> applyIdPattern(Resource r, String value) {
        if (r.idPattern() == null) {
            return Optional.of(value);
        }
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(r.idPattern()).matcher(value == null ? "" : value);
        return m.find() && m.group(1) != null && !m.group(1).isBlank() ? Optional.of(m.group(1)) : Optional.empty();
    }

    private static String singular(String resourceName) {
        String last = resourceName.substring(resourceName.lastIndexOf('/') + 1);
        return last.endsWith("s") && last.length() > 1 ? last.substring(0, last.length() - 1) : last;
    }

    private Optional<String> markerField(Resource r, Schema<?> schema) {
        return values.markerField(schema, r.markerField(), Marker.LENGTH);
    }

    /** The filled-in path of one object: ancestors' IDs in the path, the object's ID in the path or query. */
    private String itemPath(Endpoint e, List<String> ancestorIds, String id) {
        if (e.idQueryParam() != null) {
            return Endpoint.fill(e.path(), ancestorIds) + query(e, id);
        }
        List<String> values = new ArrayList<>(ancestorIds);
        values.add(id);
        return Endpoint.fill(e.path(), values) + query(e, null);
    }

    /** "?id=7&a=1" for the endpoint's ID query parameter (when {@code id} is given) and required ones, or "". */
    private String query(Endpoint e, String id) {
        StringBuilder sb = new StringBuilder();
        if (id != null && e.idQueryParam() != null) {
            sb.append('?').append(URLEncoder.encode(e.idQueryParam(), StandardCharsets.UTF_8)).append('=')
                    .append(URLEncoder.encode(id, StandardCharsets.UTF_8));
        }
        for (Parameter p : e.requiredQueryParams()) {
            JsonNode value = values.generate(p.getSchema());
            sb.append(sb.isEmpty() ? '?' : '&')
                    .append(URLEncoder.encode(p.getName(), StandardCharsets.UTF_8))
                    .append('=')
                    .append(URLEncoder.encode(value.isValueNode() ? value.asText() : value.toString(), StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ plumbing

    private HttpResult send(String method, String path, Identity as, String body) throws IOException, InterruptedException {
        HttpResult result = api.send(method, path, as, body);
        log.accept("  " + method + " " + path + " as " + as.name() + " -> " + result.status());
        return result;
    }

    private void record(Resource r, CheckKind kind, Endpoint e, Observation o, Observation b, Observation a,
            Classification c, HttpResult proof, String evidence) {
        results.add(new CheckResult(r.name(), kind, e.key(), o, b, a, c, proof == null ? null : proof.toCurl(),
                evidence));
        if (c.verdict() == Verdict.LEAK) {
            log.accept("  LEAK: " + e.key() + ": " + c.reason());
        }
    }

    private void ifWritesAllowed(Endpoint e, Check check) throws IOException, InterruptedException, SetupException {
        if (allowWrites) {
            check.run();
        } else {
            untested.add(new Untested(e.key(), "write test: run with --allow-writes to include it"));
        }
    }

    private void guarded(Endpoint e, Check check) throws InterruptedException, ConnectException {
        try {
            check.run();
        } catch (ConnectException ex) {
            throw ex;
        } catch (SetupException ex) {
            untested.add(new Untested(e.key(), ex.getMessage()));
        } catch (IOException ex) {
            untested.add(new Untested(e.key(), "request failed: " + message(ex)));
        }
    }

    private static String message(Exception e) {
        return e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
    }

    @FunctionalInterface
    private interface Check {
        void run() throws IOException, InterruptedException, SetupException;
    }

    /** The scanner couldn't set up a valid test, which is different from the API being safe. */
    static final class SetupException extends Exception {
        SetupException(String message) {
            super(message);
        }
    }
}
