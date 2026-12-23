package bolascanner.scanner.spec;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.oas.models.PathItem;
import io.swagger.v3.oas.models.parameters.Parameter;
import io.swagger.v3.parser.OpenAPIV3Parser;
import io.swagger.v3.parser.core.models.ParseOptions;
import io.swagger.v3.parser.core.models.SwaggerParseResult;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** A parsed OpenAPI 3.x spec, flattened into a list of endpoints. */
public final class ApiSpec {

    private final String location;
    private final OpenAPI openApi;
    private final List<Endpoint> endpoints;

    private ApiSpec(String location, OpenAPI openApi) {
        this.location = location;
        this.openApi = openApi;
        this.endpoints = flatten(openApi);
    }

    /** Loads from a file path or an http(s) URL. */
    public static ApiSpec load(String location) {
        SwaggerParseResult result = new OpenAPIV3Parser().readLocation(location, null, options());
        return fromResult(location, result);
    }

    /** Parses spec text directly (used by tests). */
    public static ApiSpec parse(String content) {
        SwaggerParseResult result = new OpenAPIV3Parser().readContents(content, null, options());
        return fromResult("<inline>", result);
    }

    private static ParseOptions options() {
        ParseOptions options = new ParseOptions();
        options.setResolve(true);
        options.setResolveFully(true); // inline every $ref so schemas can be walked directly
        return options;
    }

    private static ApiSpec fromResult(String location, SwaggerParseResult result) {
        if (result == null || result.getOpenAPI() == null) {
            List<String> messages = result == null || result.getMessages() == null ? List.of() : result.getMessages();
            throw new IllegalArgumentException("could not read OpenAPI spec from " + location
                    + (messages.isEmpty() ? "" : ": " + String.join("; ", messages)));
        }
        return new ApiSpec(location, result.getOpenAPI());
    }

    private static List<Endpoint> flatten(OpenAPI api) {
        List<Endpoint> result = new ArrayList<>();
        if (api.getPaths() == null) {
            return result;
        }
        for (Map.Entry<String, PathItem> entry : api.getPaths().entrySet()) {
            PathItem item = entry.getValue();
            Map<String, Operation> ops = new LinkedHashMap<>();
            put(ops, "GET", item.getGet());
            put(ops, "POST", item.getPost());
            put(ops, "PUT", item.getPut());
            put(ops, "PATCH", item.getPatch());
            put(ops, "DELETE", item.getDelete());
            for (Map.Entry<String, Operation> op : ops.entrySet()) {
                result.add(new Endpoint(op.getKey(), entry.getKey(), op.getValue(),
                        mergeParameters(item.getParameters(), op.getValue().getParameters())));
            }
        }
        return List.copyOf(result);
    }

    private static void put(Map<String, Operation> ops, String method, Operation op) {
        if (op != null) {
            ops.put(method, op);
        }
    }

    /** Operation-level parameters override path-level ones with the same name and location. */
    private static List<Parameter> mergeParameters(List<Parameter> pathLevel, List<Parameter> opLevel) {
        Map<String, Parameter> merged = new LinkedHashMap<>();
        for (List<Parameter> list : List.of(
                pathLevel == null ? List.<Parameter>of() : pathLevel,
                opLevel == null ? List.<Parameter>of() : opLevel)) {
            for (Parameter p : list) {
                merged.put(p.getIn() + ":" + p.getName(), p);
            }
        }
        return new ArrayList<>(merged.values());
    }

    public String location() {
        return location;
    }

    public List<Endpoint> endpoints() {
        return endpoints;
    }

    public Optional<Endpoint> find(String method, String path) {
        String normalized = Endpoint.normalize(path);
        return endpoints.stream()
                .filter(e -> e.method().equalsIgnoreCase(method) && e.normalizedPath().equals(normalized))
                .findFirst();
    }

    /**
     * Parses "GET /invoices/{id}" and looks it up. "GET /reports?report_id={id}" names an endpoint whose
     * object ID is sent as the {@code report_id} query parameter.
     */
    public Endpoint require(String key) {
        String[] parts = key.trim().split("\\s+", 2);
        if (parts.length != 2) {
            throw new IllegalArgumentException("endpoint must look like 'METHOD /path': " + key);
        }
        String path = parts[1];
        String idQuery = null;
        int q = path.indexOf('?');
        if (q >= 0) {
            String query = path.substring(q + 1);
            path = path.substring(0, q);
            if (!query.matches("[A-Za-z0-9_.\\-\\[\\]]+=\\{id}")) {
                throw new IllegalArgumentException("the query part must look like 'name={id}': " + key);
            }
            idQuery = query.substring(0, query.indexOf('='));
        }
        Endpoint e = find(parts[0], path).orElseThrow(
                () -> new IllegalArgumentException("endpoint not found in the spec: " + key));
        return idQuery == null ? e : e.withIdQueryParam(idQuery);
    }

    /** The first absolute server URL in the spec, if any. */
    public Optional<String> serverUrl() {
        if (openApi.getServers() == null) {
            return Optional.empty();
        }
        return openApi.getServers().stream()
                .map(s -> s.getUrl())
                .filter(u -> u != null && (u.startsWith("http://") || u.startsWith("https://")))
                .findFirst();
    }
}
