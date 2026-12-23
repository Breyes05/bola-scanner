package bolascanner.scanner.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

class JsonPathTest {

    private final JsonNode doc = parse("{\"id\": 7, \"data\": {\"token\": \"abc\", \"items\": [{\"id\": \"x\"}]}, \"gone\": null}");

    private static JsonNode parse(String s) {
        try {
            return new ObjectMapper().readTree(s);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void readsFieldsNestedFieldsAndIndexes() {
        assertEquals("7", JsonPath.compile("$.id").read(doc).orElseThrow().asText());
        assertEquals("abc", JsonPath.compile("$.data.token").read(doc).orElseThrow().asText());
        assertEquals("x", JsonPath.compile("$.data.items[0].id").read(doc).orElseThrow().asText());
        assertEquals(doc, JsonPath.compile("$").read(doc).orElseThrow());
    }

    @Test
    void missingOrNullIsEmpty() {
        assertTrue(JsonPath.compile("$.nope").read(doc).isEmpty());
        assertTrue(JsonPath.compile("$.data.items[5].id").read(doc).isEmpty());
        assertTrue(JsonPath.compile("$.gone").read(doc).isEmpty());
        assertTrue(JsonPath.compile("$.id.deeper").read(doc).isEmpty());
    }

    @Test
    void rejectsInvalidExpressions() {
        assertThrows(IllegalArgumentException.class, () -> JsonPath.compile("id"));
        assertThrows(IllegalArgumentException.class, () -> JsonPath.compile("$..id"));
        assertThrows(IllegalArgumentException.class, () -> JsonPath.compile("$.items[*]"));
        assertThrows(IllegalArgumentException.class, () -> JsonPath.compile("$.items[0"));
    }
}
