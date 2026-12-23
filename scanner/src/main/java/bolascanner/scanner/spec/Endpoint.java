package bolascanner.scanner.spec;

import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.oas.models.media.Content;
import io.swagger.v3.oas.models.media.MediaType;
import io.swagger.v3.oas.models.media.Schema;
import io.swagger.v3.oas.models.parameters.Parameter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** One operation from the spec: a method on a path template. */
public record Endpoint(String method, String path, Operation operation, List<Parameter> parameters) {

    private static final Pattern PATH_PARAM = Pattern.compile("\\{([^}/]+)}");

    public Endpoint {
        parameters = parameters == null ? List.of() : List.copyOf(parameters);
    }

    /** "GET /invoices/{id}": how endpoints are named in config files and reports. */
    public String key() {
        return method + " " + path;
    }

    /** Path parameter names in the order they appear in the template. */
    public List<String> pathParams() {
        return pathParams(path);
    }

    public static List<String> pathParams(String template) {
        List<String> names = new ArrayList<>();
        Matcher m = PATH_PARAM.matcher(template);
        while (m.find()) {
            names.add(m.group(1));
        }
        return names;
    }

    /** Template with parameter names erased, so /a/{id} and /a/{invoiceId} compare equal. */
    public String normalizedPath() {
        return normalize(path);
    }

    public static String normalize(String template) {
        String p = PATH_PARAM.matcher(template).replaceAll("{}");
        return p.length() > 1 && p.endsWith("/") ? p.substring(0, p.length() - 1) : p;
    }

    /** Fills the path template, in order, with the given values. */
    public static String fill(String template, List<String> values) {
        List<String> names = pathParams(template);
        if (names.size() != values.size()) {
            throw new IllegalArgumentException(
                    template + " has " + names.size() + " path parameters, got " + values.size() + " values");
        }
        String result = template;
        for (int i = 0; i < names.size(); i++) {
            result = result.replace("{" + names.get(i) + "}", encodePathSegment(values.get(i)));
        }
        return result;
    }

    private static String encodePathSegment(String value) {
        return java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8).replace("+", "%20");
    }

    /** The JSON request body schema, if the operation takes one. */
    public Optional<Schema<?>> requestBodySchema() {
        if (operation.getRequestBody() == null) {
            return Optional.empty();
        }
        Content content = operation.getRequestBody().getContent();
        if (content == null || content.isEmpty()) {
            return Optional.empty();
        }
        for (Map.Entry<String, MediaType> e : content.entrySet()) {
            String type = e.getKey().toLowerCase();
            if ((type.contains("json") || type.equals("*/*")) && e.getValue().getSchema() != null) {
                return Optional.of(e.getValue().getSchema());
            }
        }
        return Optional.empty();
    }

    /** Required query parameters: the scanner has to send something for these. */
    public List<Parameter> requiredQueryParams() {
        return parameters.stream()
                .filter(p -> "query".equals(p.getIn()) && Boolean.TRUE.equals(p.getRequired()))
                .toList();
    }

    @Override
    public String toString() {
        return key();
    }
}
