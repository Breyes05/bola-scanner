package bolascanner.scanner.spec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.swagger.v3.oas.models.media.Schema;
import org.junit.jupiter.api.Test;

class ValueGeneratorTest {

    private static final String SPEC = """
            openapi: 3.0.3
            info: {title: t, version: '1'}
            paths:
              /things:
                post:
                  requestBody:
                    content:
                      application/json:
                        schema: {$ref: '#/components/schemas/Thing'}
                  responses: {'201': {description: ok}}
            components:
              schemas:
                Thing:
                  type: object
                  required: [code, title]
                  properties:
                    id: {type: integer, readOnly: true}
                    code: {type: string, minLength: 6, maxLength: 8}
                    title: {type: string, maxLength: 10}
                    summary: {type: string, maxLength: 100}
                    status: {type: string, enum: [open, closed]}
                    email: {type: string, format: email}
                    count: {type: integer, minimum: 5, maximum: 9}
                    price: {type: number, minimum: 0, exclusiveMinimum: true}
                    tags: {type: array, minItems: 2, items: {type: string}}
                    owner:
                      type: object
                      properties:
                        name: {type: string, example: Example Name}
            """;

    private final ValueGenerator gen = new ValueGenerator();
    private final Schema<?> thing = ApiSpec.parse(SPEC).require("POST /things").requestBodySchema().orElseThrow();

    @Test
    void respectsConstraintsAndSkipsReadOnly() {
        JsonNode v = gen.generate(thing);
        assertFalse(v.has("id"), "readOnly fields must not be sent");
        String code = v.get("code").asText();
        assertTrue(code.length() >= 6 && code.length() <= 8, code);
        assertEquals("open", v.get("status").asText());
        assertEquals("bola-scanner@example.com", v.get("email").asText());
        assertEquals(5, v.get("count").asInt());
        assertTrue(v.get("price").decimalValue().signum() > 0);
        assertEquals(2, v.get("tags").size());
        assertEquals("Example Name", v.get("owner").get("name").asText());
    }

    @Test
    void markerGoesInAFreeTextFieldThatIsLongEnough() {
        // "title" is preferred by name but maxLength 10 is too short for a 17-char marker; "summary" fits.
        assertEquals("summary", gen.markerField(thing, null, 17).orElseThrow());
        // "code" is the first string property, but at maxLength 8 it's too short even for a short marker.
        assertEquals("title", gen.markerField(thing, null, 9).orElseThrow());
    }

    @Test
    void configuredMarkerFieldMustBeEligible() {
        assertEquals("summary", gen.markerField(thing, "summary", 17).orElseThrow());
        assertTrue(gen.markerField(thing, "status", 17).isEmpty(), "enum fields can't carry a marker");
    }

    @Test
    void nullableStringsCanCarryTheMarker() {
        // Pydantic's Optional[str]: anyOf [string, null]. Very common in FastAPI specs.
        Schema<?> s = ApiSpec.parse("""
                openapi: 3.1.0
                info: {title: t, version: '1'}
                paths:
                  /a:
                    post:
                      requestBody:
                        content:
                          application/json:
                            schema:
                              type: object
                              properties:
                                code: {type: string, maxLength: 5}
                                notes: {anyOf: [{type: string}, {type: 'null'}]}
                      responses: {'201': {description: ok}}
                """).require("POST /a").requestBodySchema().orElseThrow();
        assertEquals("notes", gen.markerField(s, null, 17).orElseThrow());
    }

    @Test
    void mediaTypeExampleIsTheBaseThenOverridesThenMarker() {
        ApiSpec spec = ApiSpec.parse("""
                openapi: 3.0.1
                info: {title: t, version: '1'}
                paths:
                  /r:
                    post:
                      requestBody:
                        content:
                          application/json:
                            schema:
                              type: object
                              properties:
                                callback: {type: string}
                                vin: {type: string}
                                details: {type: string}
                            example: {callback: "http://localhost/hook", vin: "EXAMPLEVIN", details: "hi"}
                      responses: {'201': {description: ok}}
                """);
        Endpoint e = spec.require("POST /r");
        JsonNode body = gen.body(e.requestBodySchema().orElseThrow(), e.requestBodyExample().orElseThrow(),
                java.util.Map.of("vin", com.fasterxml.jackson.databind.node.TextNode.valueOf("REALVIN")), "details", "bola-x");
        assertEquals("http://localhost/hook", body.get("callback").asText(), "valid example values are kept");
        assertEquals("REALVIN", body.get("vin").asText(), "config overrides win over the example");
        assertEquals("bola-x", body.get("details").asText(), "the marker wins over both");
    }

    @Test
    void bodyPlacesTheMarker() {
        JsonNode body = gen.body(thing, "summary", "bola-0123456789ab");
        assertEquals("bola-0123456789ab", body.get("summary").asText());
    }
}
