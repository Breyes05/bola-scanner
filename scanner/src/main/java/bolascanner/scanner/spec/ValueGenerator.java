package bolascanner.scanner.spec;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.swagger.v3.oas.models.media.Schema;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Builds a request body that a schema will accept, and picks a string field to carry the marker.
 *
 * <p>Precedence for each value: enum, example, default, then a value derived from type, format and
 * constraints (minLength/maxLength, minimum/maximum, minItems). readOnly properties are left out.
 */
public final class ValueGenerator {

    /** Field names that are usually free text and echoed back in responses: good marker carriers. */
    private static final List<String> PREFERRED_MARKER_FIELDS = List.of(
            "description", "name", "title", "text", "note", "notes", "comment", "content",
            "body", "message", "summary", "label", "details");

    private static final int MAX_DEPTH = 8;

    private final ObjectMapper mapper = new ObjectMapper();
    private final JsonNodeFactory nodes = JsonNodeFactory.instance;

    /** A value for {@code schema}, with {@code marker} placed in {@code markerField} when given. */
    public JsonNode body(Schema<?> schema, String markerField, String marker) {
        return body(schema, null, Map.of(), markerField, marker);
    }

    /**
     * A request body: the spec's example when it's an object (it's usually realistic and valid), else a
     * value generated from the schema. Then fixed {@code overrides} from the config are applied, then
     * the marker.
     */
    public JsonNode body(Schema<?> schema, Object example, Map<String, JsonNode> overrides, String markerField,
            String marker) {
        // swagger-parser hands examples over as Maps or as Jackson nodes, depending on the spec version.
        JsonNode fromExample = example == null ? null : mapper.valueToTree(example);
        JsonNode value = fromExample != null && fromExample.isObject() ? fromExample.deepCopy() : generate(schema, 0);
        if (value instanceof ObjectNode object) {
            overrides.forEach((k, v) -> object.set(k, v.deepCopy()));
            if (markerField != null) {
                object.put(markerField, marker);
            }
        }
        return value;
    }

    /**
     * The top-level string property that will carry the marker: the preferred name if it fits, then a
     * free-text-sounding name, then any plain string property long enough to hold it.
     */
    public Optional<String> markerField(Schema<?> schema, String preferred, int markerLength) {
        Map<String, Schema<?>> props = properties(schema);
        List<String> eligible = new ArrayList<>();
        for (Map.Entry<String, Schema<?>> e : props.entrySet()) {
            if (canHoldMarker(e.getValue(), markerLength)) {
                eligible.add(e.getKey());
            }
        }
        if (preferred != null) {
            return eligible.contains(preferred) ? Optional.of(preferred) : Optional.empty();
        }
        for (String name : PREFERRED_MARKER_FIELDS) {
            for (String field : eligible) {
                if (field.equalsIgnoreCase(name)) {
                    return Optional.of(field);
                }
            }
        }
        return eligible.stream().findFirst();
    }

    private boolean canHoldMarker(Schema<?> property, int markerLength) {
        if (Boolean.TRUE.equals(property.getReadOnly())) {
            return false;
        }
        Schema<?> s = Schemas.unwrapNullable(property);
        return "string".equals(Schemas.type(s))
                && !Boolean.TRUE.equals(s.getReadOnly())
                && (s.getEnum() == null || s.getEnum().isEmpty())
                && s.getFormat() == null
                && s.getPattern() == null
                && (s.getMaxLength() == null || s.getMaxLength() >= markerLength);
    }

    // ------------------------------------------------------------------ generation

    public JsonNode generate(Schema<?> schema) {
        return generate(schema, 0);
    }

    private JsonNode generate(Schema<?> schema, int depth) {
        if (schema == null || depth > MAX_DEPTH) {
            return nodes.nullNode();
        }
        if (schema.getEnum() != null && !schema.getEnum().isEmpty()) {
            return mapper.valueToTree(schema.getEnum().get(0));
        }
        Object example = Schemas.example(schema);
        if (example != null) {
            return mapper.valueToTree(example);
        }
        if (schema.getDefault() != null) {
            return mapper.valueToTree(schema.getDefault());
        }
        if (schema.getOneOf() != null && !schema.getOneOf().isEmpty()) {
            return generate(schema.getOneOf().get(0), depth + 1);
        }
        if (schema.getAnyOf() != null && !schema.getAnyOf().isEmpty()) {
            return generate(schema.getAnyOf().get(0), depth + 1);
        }

        String type = Schemas.type(schema);
        if (type == null && (schema.getAllOf() != null || schema.getProperties() != null)) {
            type = "object";
        }
        if (type == null) {
            return nodes.textNode("bola");
        }
        return switch (type) {
            case "object" -> object(schema, depth);
            case "array" -> array(schema, depth);
            case "string" -> nodes.textNode(string(schema));
            case "integer" -> nodes.numberNode(number(schema).toBigInteger());
            case "number" -> nodes.numberNode(number(schema));
            case "boolean" -> nodes.booleanNode(true);
            default -> nodes.nullNode();
        };
    }

    private ObjectNode object(Schema<?> schema, int depth) {
        ObjectNode object = nodes.objectNode();
        for (Map.Entry<String, Schema<?>> e : properties(schema).entrySet()) {
            if (!Boolean.TRUE.equals(e.getValue().getReadOnly())) {
                object.set(e.getKey(), generate(e.getValue(), depth + 1));
            }
        }
        return object;
    }

    private ArrayNode array(Schema<?> schema, int depth) {
        ArrayNode array = nodes.arrayNode();
        int count = Math.max(1, schema.getMinItems() == null ? 1 : schema.getMinItems());
        for (int i = 0; i < count; i++) {
            array.add(generate(schema.getItems(), depth + 1));
        }
        return array;
    }

    private String string(Schema<?> s) {
        String format = s.getFormat() == null ? "" : s.getFormat();
        String value = switch (format) {
            case "date-time" -> "2026-01-01T00:00:00Z";
            case "date" -> "2026-01-01";
            case "time" -> "12:00:00";
            case "email" -> "bola-scanner@example.com";
            case "uuid" -> UUID.randomUUID().toString();
            case "uri", "url" -> "https://example.com/bola";
            case "hostname" -> "example.com";
            case "ipv4" -> "192.0.2.1";
            case "ipv6" -> "2001:db8::1";
            case "byte" -> "Ym9sYQ==";
            case "password" -> "Bola-Scanner-1!";
            default -> "bola";
        };
        if (!format.isEmpty()) {
            return value; // formatted values have fixed shapes; padding would break them
        }
        int min = s.getMinLength() == null ? 0 : s.getMinLength();
        StringBuilder sb = new StringBuilder(value);
        while (sb.length() < min) {
            sb.append('x');
        }
        if (s.getMaxLength() != null && sb.length() > s.getMaxLength()) {
            sb.setLength(s.getMaxLength());
        }
        return sb.toString();
    }

    private BigDecimal number(Schema<?> s) {
        BigDecimal value = BigDecimal.ONE;
        BigDecimal min = s.getMinimum();
        boolean exclusiveMin = Boolean.TRUE.equals(s.getExclusiveMinimum());
        if (s.getExclusiveMinimumValue() != null) { // OpenAPI 3.1 style
            min = s.getExclusiveMinimumValue();
            exclusiveMin = true;
        }
        if (min != null && (value.compareTo(min) < 0 || (exclusiveMin && value.compareTo(min) == 0))) {
            value = exclusiveMin ? min.add(BigDecimal.ONE) : min;
        }
        BigDecimal max = s.getExclusiveMaximumValue() != null ? s.getExclusiveMaximumValue() : s.getMaximum();
        boolean exclusiveMax = s.getExclusiveMaximumValue() != null || Boolean.TRUE.equals(s.getExclusiveMaximum());
        if (max != null && (value.compareTo(max) > 0 || (exclusiveMax && value.compareTo(max) == 0))) {
            value = exclusiveMax ? max.subtract(BigDecimal.ONE) : max;
        }
        return value;
    }

    /** Properties including those merged in from allOf. */
    @SuppressWarnings({"rawtypes", "unchecked"})
    static Map<String, Schema<?>> properties(Schema<?> schema) {
        Map<String, Schema<?>> props = new LinkedHashMap<>();
        if (schema == null) {
            return props;
        }
        if (schema.getAllOf() != null) {
            for (Schema part : schema.getAllOf()) {
                props.putAll(properties(part));
            }
        }
        if (schema.getProperties() != null) {
            Map<String, Schema> own = (Map) schema.getProperties();
            own.forEach((k, v) -> props.put(k, v));
        }
        return props;
    }
}
