package bolascanner.scanner.plan;

import bolascanner.scanner.config.ScanConfig;
import bolascanner.scanner.spec.ApiSpec;
import bolascanner.scanner.spec.Endpoint;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Works out, from REST path conventions, which endpoints operate on which resource.
 *
 * <ul>
 *   <li>{@code POST /invoices} creates a resource whose objects live at {@code /invoices/{x}}</li>
 *   <li>GET/PUT/PATCH/DELETE on {@code /invoices/{x}} act on one object</li>
 *   <li>GET on {@code /invoices} lists them</li>
 *   <li>{@code POST /projects/{p}/notes} is a child of the resource at {@code /projects/{p}}</li>
 * </ul>
 *
 * A config file can fix what conventions get wrong: add endpoints, set a parent, or skip endpoints.
 */
public final class ResourceInference {

    private static final Set<String> ITEM_METHODS = Set.of("GET", "PUT", "PATCH", "DELETE");

    private final ApiSpec spec;
    private final ScanConfig config;

    public ResourceInference(ApiSpec spec, ScanConfig config) {
        this.spec = spec;
        this.config = config == null ? ScanConfig.empty() : config;
    }

    public ScanPlan plan() {
        Map<Endpoint, Resource> byCreate = new LinkedHashMap<>();
        for (Endpoint e : spec.endpoints()) {
            if (e.method().equals("POST") && endsWithLiteral(e.path())) {
                Resource r = new Resource(nameFor(e.path()), e);
                addConventionalEndpoints(r);
                if (!r.items().isEmpty() || !r.lists().isEmpty()) {
                    byCreate.put(e, r);
                }
            }
        }

        Map<String, String> unresolved = new LinkedHashMap<>(); // resource name -> reason
        linkParents(byCreate.values(), unresolved);
        List<Resource> existing = applyOverrides(byCreate, unresolved);

        List<Untested> untested = new ArrayList<>();
        List<Resource> resources = new ArrayList<>(byCreate.values());
        resources.addAll(existing);
        resources.sort(Comparator.comparingInt(Resource::depth).thenComparing(Resource::name));

        // A resource whose parent can't be created can't be tested, nor can its children.
        List<Resource> testable = new ArrayList<>();
        Set<Resource> dropped = new HashSet<>();
        for (Resource r : resources) {
            String reason = unresolved.get(r.name());
            if (reason == null && r.parent() != null && dropped.contains(r.parent())) {
                reason = "its parent resource '" + r.parent().name() + "' can't be tested";
            }
            if (reason == null && r.create() != null && r.create().pathParams().size() != r.depth()) {
                reason = "the create path's parameters don't match its parent chain (" + r.depth() + " expected)";
            }
            if (reason != null) {
                dropped.add(r);
                for (Endpoint e : r.allEndpoints()) {
                    untested.add(new Untested(e.key(), reason));
                }
            } else {
                testable.add(r);
            }
        }

        removeParamCountMismatches(testable, untested);
        applySkips(testable, untested);

        // Anything left over with a path parameter is an object endpoint we couldn't link to a create.
        Set<String> accounted = new LinkedHashSet<>();
        testable.forEach(r -> r.allEndpoints().forEach(e -> accounted.add(e.key())));
        untested.forEach(u -> accounted.add(u.endpoint()));
        for (Endpoint e : spec.endpoints()) {
            if (!e.pathParams().isEmpty() && !accounted.contains(e.key())) {
                untested.add(new Untested(e.key(),
                        "no create operation linked to this path (add it to a resource in the config file)"));
            }
        }
        return new ScanPlan(testable, untested);
    }

    // ------------------------------------------------------------------ conventions

    private void addConventionalEndpoints(Resource r) {
        String collection = r.create().normalizedPath();
        for (Endpoint e : spec.endpoints()) {
            if (ITEM_METHODS.contains(e.method()) && e.normalizedPath().equals(r.itemPathPattern())) {
                r.addItem(e);
            } else if (e.method().equals("GET") && e.normalizedPath().equals(collection)) {
                r.addList(e);
            }
        }
    }

    private static void linkParents(Iterable<Resource> resources, Map<String, String> unresolved) {
        Map<String, Resource> byItemPattern = new LinkedHashMap<>();
        resources.forEach(r -> {
            if (r.itemPathPattern() != null) {
                byItemPattern.put(r.itemPathPattern(), r);
            }
        });
        for (Resource r : resources) {
            if (r.create() == null || r.create().pathParams().isEmpty()) {
                continue;
            }
            String collection = r.create().normalizedPath();
            String parentPattern = collection.substring(0, collection.lastIndexOf('/'));
            Resource parent = byItemPattern.get(parentPattern);
            if (parent != null) {
                r.setParent(parent);
            } else {
                unresolved.put(r.name(), "needs a parent object, but nothing in the spec creates objects at "
                        + parentPattern + " (set 'parent' in the config file)");
            }
        }
    }

    // ------------------------------------------------------------------ config

    /** Applies the config's resource settings. Returns the resources made from {@code existing} objects. */
    private List<Resource> applyOverrides(Map<Endpoint, Resource> byCreate, Map<String, String> unresolved) {
        Map<String, Resource> byName = new LinkedHashMap<>();
        byCreate.values().forEach(r -> byName.put(r.name(), r));
        List<Resource> existingResources = new ArrayList<>();

        // First pass: find or create each overridden resource, so parents can refer to any of them.
        Map<String, Resource> overridden = new LinkedHashMap<>();
        for (Map.Entry<String, ScanConfig.ResourceOverride> entry : config.resources().entrySet()) {
            String name = entry.getKey();
            ScanConfig.ResourceOverride o = entry.getValue();
            Resource r;
            if (o.existing() != null) {
                if (o.create() != null) {
                    throw new IllegalArgumentException("resources." + name + ": use either 'create' or 'existing', not both");
                }
                ScanConfig.Existing ex = o.existing();
                if (ex.request() == null || ex.id() == null || ex.marker() == null) {
                    throw new IllegalArgumentException("resources." + name + ".existing needs request, id and marker");
                }
                Endpoint discovery = spec.require(ex.request());
                if (!discovery.pathParams().isEmpty()) {
                    throw new IllegalArgumentException("resources." + name + ".existing.request can't have path parameters: " + ex.request());
                }
                r = new Resource(name, ex);
                existingResources.add(r);
            } else if (o.create() != null) {
                Endpoint create = spec.require(o.create());
                if (!create.method().equals("POST")) {
                    throw new IllegalArgumentException("resources." + name + ".create must be a POST: " + o.create());
                }
                r = byCreate.get(create);
                if (r == null) {
                    r = new Resource(name, create);
                    byCreate.put(create, r);
                }
            } else {
                r = byName.get(name);
                if (r == null) {
                    throw new IllegalArgumentException("resources." + name
                            + ": no inferred resource has this name, so 'create' is required. Inferred: " + byName.keySet());
                }
            }
            byName.put(name, r);
            byName.put(r.name(), r);
            overridden.put(name, r);
        }

        for (Map.Entry<String, Resource> entry : overridden.entrySet()) {
            ScanConfig.ResourceOverride o = config.resources().get(entry.getKey());
            Resource r = entry.getValue();
            if (o.id() != null) {
                r.setIdPath(o.id());
            }
            if (o.markerField() != null) {
                r.setMarkerField(o.markerField());
            }
            if (o.idPattern() != null) {
                try {
                    if (java.util.regex.Pattern.compile(o.idPattern()).matcher("").groupCount() < 1) {
                        throw new IllegalArgumentException("resources." + entry.getKey() + ".idPattern needs a (group) around the ID");
                    }
                } catch (java.util.regex.PatternSyntaxException ex) {
                    throw new IllegalArgumentException("resources." + entry.getKey() + ".idPattern isn't a valid regex: " + ex.getDescription());
                }
                r.setIdPattern(o.idPattern());
            }
            if (!o.body().isEmpty()) {
                r.setBodyOverrides(o.body());
            }
            if (Boolean.TRUE.equals(o.shared())) {
                r.setShared(true);
            }
            if (o.parent() != null && r.existing() != null) {
                throw new IllegalArgumentException("resources." + entry.getKey() + ": 'parent' isn't supported for existing objects");
            }
            if (o.parent() != null) {
                Resource parent = byName.get(o.parent());
                if (parent == null) {
                    throw new IllegalArgumentException("resources." + entry.getKey() + ".parent: unknown resource '"
                            + o.parent() + "'. Known: " + byName.keySet());
                }
                if (parent == r || parent.ancestors().contains(r)) {
                    throw new IllegalArgumentException("resources." + entry.getKey() + ".parent creates a cycle");
                }
                r.setParent(parent);
                unresolved.remove(r.name());
            }
        }

        // Endpoints last, since whether one is an item or a list depends on the resource's depth.
        for (Map.Entry<String, Resource> entry : overridden.entrySet()) {
            Resource r = entry.getValue();
            for (String key : config.resources().get(entry.getKey()).endpoints()) {
                Endpoint e = spec.require(key);
                int params = e.pathParams().size();
                if (e.idQueryParam() != null) {
                    if (!ITEM_METHODS.contains(e.method()) || params != r.depth()) {
                        throw new IllegalArgumentException("resources." + entry.getKey() + ".endpoints: " + key
                                + " doesn't fit: with the ID in the query, it needs " + r.depth() + " path parameter(s)");
                    }
                    r.addItem(e);
                } else if (ITEM_METHODS.contains(e.method()) && params == r.depth() + 1) {
                    r.addItem(e);
                } else if (e.method().equals("GET") && params == r.depth()) {
                    r.addList(e);
                } else {
                    throw new IllegalArgumentException("resources." + entry.getKey() + ".endpoints: " + key
                            + " doesn't fit: a single-object endpoint needs " + (r.depth() + 1)
                            + " path parameter(s), a list endpoint needs " + r.depth());
                }
            }
        }
        return existingResources;
    }

    private void applySkips(List<Resource> resources, List<Untested> untested) {
        for (String key : config.skip()) {
            Endpoint e = spec.require(key);
            for (Resource r : new ArrayList<>(resources)) {
                if (e.equals(r.create())) {
                    resources.remove(r);
                    for (Endpoint each : r.allEndpoints()) {
                        untested.add(new Untested(each.key(),
                                each.equals(e) ? "skipped in config" : "its create operation is skipped in config"));
                    }
                } else if (r.remove(e)) {
                    untested.add(new Untested(e.key(), "skipped in config"));
                }
            }
        }
    }

    /** Endpoints must have exactly one path parameter per ancestor (plus one for the object's own ID). */
    private static void removeParamCountMismatches(List<Resource> resources, List<Untested> untested) {
        for (Resource r : resources) {
            for (Endpoint e : r.items()) {
                if (e.pathParams().size() != r.expectedPathParams(e)) {
                    r.remove(e);
                    untested.add(new Untested(e.key(), "path parameters don't line up with resource '" + r.name() + "'"));
                }
            }
            for (Endpoint e : r.lists()) {
                if (e.pathParams().size() != r.depth()) {
                    r.remove(e);
                    untested.add(new Untested(e.key(), "path parameters don't line up with resource '" + r.name() + "'"));
                }
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    private static boolean endsWithLiteral(String path) {
        String trimmed = path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
        String last = trimmed.substring(trimmed.lastIndexOf('/') + 1);
        return !last.isEmpty() && !last.startsWith("{");
    }

    /** "/projects/{projectId}/notes" becomes "projects/notes". */
    static String nameFor(String path) {
        List<String> literals = new ArrayList<>();
        for (String segment : path.split("/")) {
            if (!segment.isEmpty() && !segment.startsWith("{")) {
                literals.add(segment);
            }
        }
        return String.join("/", literals);
    }
}
