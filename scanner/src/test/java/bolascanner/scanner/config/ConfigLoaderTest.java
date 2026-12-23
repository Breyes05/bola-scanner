package bolascanner.scanner.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

class ConfigLoaderTest {

    private final ConfigLoader loader = new ConfigLoader(Map.of("ALICE_PW", "s3cret", "EMPTY", "")::get);

    @Test
    void parsesAFullConfig() {
        ScanConfig c = loader.parse("""
                target: http://localhost:8080
                spec: openapi.yaml
                allowWrites: true
                auth:
                  login:
                    request: POST /auth/login
                    body: {"user": "{username}", "pass": "{password}"}
                    token: $.access_token
                users:
                  owner: {username: alice, password: "${ALICE_PW}"}
                  other: {headers: {X-Api-Key: abc}}
                resources:
                  invoices:
                    create: POST /invoices
                    endpoints:
                      - GET /safe/invoices/{id}
                skip: [DELETE /account]
                """, "test");

        assertEquals("http://localhost:8080", c.target());
        assertEquals(Boolean.TRUE, c.allowWrites());
        assertEquals("POST /auth/login", c.auth().login().request());
        assertEquals("{username}", c.auth().login().body().get("user").asText());
        assertEquals("s3cret", c.users().owner().password());
        assertEquals("abc", c.users().other().headers().get("X-Api-Key"));
        assertEquals("POST /invoices", c.resources().get("invoices").create());
        assertEquals(1, c.skip().size());
    }

    @Test
    void environmentDefaultsAndEmptyValues() {
        assertEquals("pw: fallback", loader.interpolate("pw: ${NOT_SET:-fallback}", "t"));
        assertEquals("pw: ", loader.interpolate("pw: ${EMPTY:-fallback}", "t"));
    }

    @Test
    void missingVariablesAreAllNamed() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> loader.interpolate("a: ${ONE}\nb: ${TWO}", "bola.yml"));
        assertTrue(e.getMessage().contains("ONE") && e.getMessage().contains("TWO"), e.getMessage());
    }

    @Test
    void commentedOutVariablesAreIgnored() {
        assertEquals("\n# token: ${NOT_SET}\nx: 1", loader.interpolate("\n# token: ${NOT_SET}\nx: 1", "t"));
    }

    @Test
    void typosAreErrorsNotSilentlyIgnored() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> loader.parse("resources: {invoices: {endpoint: [\"GET /x/{id}\"]}}", "bola.yml"));
        assertTrue(e.getMessage().contains("endpoint"), e.getMessage());
    }

    @Test
    void unquotedBracesInAFlowListGetAHint() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> loader.parse("resources: {invoices: {endpoints: [GET /x/{id}]}}", "bola.yml"));
        assertTrue(e.getMessage().contains("quote paths"), e.getMessage());
    }

    @Test
    void emptyFileIsAnEmptyConfig() {
        assertTrue(loader.parse("", "t").resources().isEmpty());
    }
}
