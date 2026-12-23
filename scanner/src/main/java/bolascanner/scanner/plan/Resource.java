package bolascanner.scanner.plan;

import bolascanner.scanner.config.ScanConfig;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.Map;
import bolascanner.scanner.spec.Endpoint;
import java.util.ArrayList;
import java.util.List;

/**
 * Something the scanner can create as the owner and then attack: the POST that creates it, the
 * endpoints that operate on one object ({@code items}) and the endpoints that list them ({@code lists}).
 * A nested resource (notes inside a project) has a {@code parent}.
 */
public final class Resource {

    private final String name;
    private final Endpoint create;
    private final ScanConfig.Existing existing;
    private Resource parent;
    private String idPath;
    private String idPattern;
    private String markerField;
    private boolean shared;
    private Map<String, JsonNode> bodyOverrides = Map.of();
    private final List<Endpoint> items = new ArrayList<>();
    private final List<Endpoint> lists = new ArrayList<>();

    Resource(String name, Endpoint create) {
        this.name = name;
        this.create = create;
        this.existing = null;
    }

    /** A resource whose test object already exists and is found, not created. */
    Resource(String name, ScanConfig.Existing existing) {
        this.name = name;
        this.create = null;
        this.existing = existing;
    }

    public String name() {
        return name;
    }

    /** The POST that creates objects, or null for an {@link #existing()} resource. */
    public Endpoint create() {
        return create;
    }

    /** How to find the owner's existing object, or null when the scanner creates one. */
    public ScanConfig.Existing existing() {
        return existing;
    }

    /** Regex extracting the ID from the value at {@link #idPath()}, or null. */
    public String idPattern() {
        return idPattern;
    }

    /** Fixed request body values from the config. */
    public Map<String, JsonNode> bodyOverrides() {
        return bodyOverrides;
    }

    void setBodyOverrides(Map<String, JsonNode> overrides) {
        this.bodyOverrides = Map.copyOf(overrides);
    }

    /** Objects are visible to all logged-in users by design. */
    public boolean shared() {
        return shared;
    }

    public Resource parent() {
        return parent;
    }

    /** JSON path to the ID in the create response, or null to auto-detect. */
    public String idPath() {
        return idPath;
    }

    /** Request field that carries the marker, or null to auto-detect. */
    public String markerField() {
        return markerField;
    }

    public List<Endpoint> items() {
        return List.copyOf(items);
    }

    public List<Endpoint> lists() {
        return List.copyOf(lists);
    }

    /** All endpoints this resource covers, including its create. */
    public List<Endpoint> allEndpoints() {
        List<Endpoint> all = new ArrayList<>();
        if (create != null) {
            all.add(create);
        }
        all.addAll(items);
        all.addAll(lists);
        return all;
    }

    /** 0 for a top-level resource, 1 for a child, and so on. */
    public int depth() {
        return parent == null ? 0 : parent.depth() + 1;
    }

    /** Ancestors, root first. */
    public List<Resource> ancestors() {
        List<Resource> chain = new ArrayList<>();
        for (Resource r = parent; r != null; r = r.parent) {
            chain.add(0, r);
        }
        return chain;
    }

    /** Normalized template of one object: "/invoices/{}". */
    String itemPathPattern() {
        return create == null ? null : create.normalizedPath() + "/{}";
    }

    /** Path parameters an item endpoint must have: one per ancestor, plus the ID unless it's in the query. */
    int expectedPathParams(Endpoint item) {
        return depth() + (item.idQueryParam() == null ? 1 : 0);
    }

    void setIdPattern(String idPattern) {
        this.idPattern = idPattern;
    }

    void setShared(boolean shared) {
        this.shared = shared;
    }

    void setParent(Resource parent) {
        this.parent = parent;
    }

    void setIdPath(String idPath) {
        this.idPath = idPath;
    }

    void setMarkerField(String markerField) {
        this.markerField = markerField;
    }

    void addItem(Endpoint e) {
        if (!items.contains(e)) {
            items.add(e);
        }
    }

    void addList(Endpoint e) {
        if (!lists.contains(e)) {
            lists.add(e);
        }
    }

    boolean remove(Endpoint e) {
        return items.remove(e) | lists.remove(e);
    }

    @Override
    public String toString() {
        return name;
    }
}
