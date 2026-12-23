package bolascanner.scanner.util;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * A deliberately small JSONPath subset, enough to say where an ID or token is in a response:
 * {@code $}, {@code $.id}, {@code $.data.id}, {@code $.items[0].id}.
 */
public final class JsonPath {

    private final String expression;
    private final List<Object> steps; // String = field name, Integer = array index

    private JsonPath(String expression, List<Object> steps) {
        this.expression = expression;
        this.steps = steps;
    }

    public static JsonPath compile(String expression) {
        if (expression == null || !expression.startsWith("$")) {
            throw new IllegalArgumentException("JSON path must start with '$': " + expression);
        }
        List<Object> steps = new ArrayList<>();
        int i = 1;
        while (i < expression.length()) {
            char c = expression.charAt(i);
            if (c == '.') {
                int end = i + 1;
                while (end < expression.length() && expression.charAt(end) != '.' && expression.charAt(end) != '[') {
                    end++;
                }
                if (end == i + 1) {
                    throw new IllegalArgumentException("empty field name in JSON path: " + expression);
                }
                steps.add(expression.substring(i + 1, end));
                i = end;
            } else if (c == '[') {
                int close = expression.indexOf(']', i);
                if (close < 0) {
                    throw new IllegalArgumentException("unclosed '[' in JSON path: " + expression);
                }
                try {
                    steps.add(Integer.parseInt(expression.substring(i + 1, close).trim()));
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("only numeric indexes are supported in JSON path: " + expression);
                }
                i = close + 1;
            } else {
                throw new IllegalArgumentException("unexpected '" + c + "' in JSON path: " + expression);
            }
        }
        return new JsonPath(expression, List.copyOf(steps));
    }

    /** The node at this path, if it exists and isn't JSON null. */
    public Optional<JsonNode> read(JsonNode root) {
        JsonNode node = root;
        for (Object step : steps) {
            if (node == null) {
                return Optional.empty();
            }
            node = step instanceof Integer index ? node.get(index) : node.get((String) step);
        }
        return node == null || node.isNull() || node.isMissingNode() ? Optional.empty() : Optional.of(node);
    }

    @Override
    public String toString() {
        return expression;
    }
}
