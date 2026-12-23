package bolascanner.scanner.spec;

import io.swagger.v3.oas.models.media.Schema;

/** Smooths over the differences between OpenAPI 3.0 and 3.1 schema objects. */
final class Schemas {

    private Schemas() {
    }

    /** "string", "object", ... 3.0 uses {@code type}; 3.1 uses a {@code types} set that may include "null". */
    static String type(Schema<?> s) {
        if (s == null) {
            return null;
        }
        if (s.getType() != null) {
            return s.getType();
        }
        if (s.getTypes() != null) {
            return s.getTypes().stream().filter(t -> !"null".equals(t)).findFirst().orElse(null);
        }
        return null;
    }

    /**
     * "string or null", written as anyOf/oneOf [{type: string}, {type: null}] (how Pydantic and many
     * other generators express Optional[str]), becomes the string schema. Anything else is returned unchanged.
     */
    @SuppressWarnings({"rawtypes", "unchecked"})
    static Schema<?> unwrapNullable(Schema<?> s) {
        // Check anyOf/oneOf before type: swagger-parser's resolveFully stamps types=[object] on the wrapper.
        if (s == null) {
            return null;
        }
        java.util.List<Schema> options = s.getAnyOf() != null ? (java.util.List) s.getAnyOf()
                : s.getOneOf() != null ? (java.util.List) s.getOneOf() : null;
        if (options == null) {
            return s;
        }
        java.util.List<Schema> nonNull = options.stream().filter(o -> !isNullType(o)).toList();
        return nonNull.size() == 1 ? nonNull.get(0) : s;
    }

    /** {type: null} in 3.0 terms, or types == {"null"} in 3.1. */
    static boolean isNullType(Schema<?> s) {
        if ("null".equals(s.getType())) {
            return true;
        }
        return s.getType() == null && s.getTypes() != null && s.getTypes().equals(java.util.Set.of("null"));
    }

    static Object example(Schema<?> s) {
        if (s.getExample() != null) {
            return s.getExample();
        }
        if (s.getExamples() != null && !s.getExamples().isEmpty()) {
            return s.getExamples().get(0);
        }
        return null;
    }
}
