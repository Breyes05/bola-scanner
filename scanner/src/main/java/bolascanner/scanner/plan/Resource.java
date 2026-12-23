package bolascanner.scanner.plan;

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
    private Resource parent;
    private String idPath;
    private String markerField;
    private final List<Endpoint> items = new ArrayList<>();
    private final List<Endpoint> lists = new ArrayList<>();

    Resource(String name, Endpoint create) {
        this.name = name;
        this.create = create;
    }

    public String name() {
        return name;
    }

    public Endpoint create() {
        return create;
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
        all.add(create);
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
        return create.normalizedPath() + "/{}";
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
