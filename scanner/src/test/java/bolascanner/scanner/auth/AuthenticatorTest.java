package bolascanner.scanner.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import bolascanner.scanner.config.ScanConfig;
import bolascanner.scanner.http.ApiClient;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class AuthenticatorTest {

    private final ObjectMapper json = new ObjectMapper();

    @Test
    void basicWhenNoLoginFlow() throws Exception {
        Identity id = new Authenticator(new ApiClient("http://unused"), null)
                .authenticate(Identity.Role.OWNER, new ScanConfig.User("alice", "pw", null));
        assertEquals(Identity.Kind.BASIC, id.kind());
        assertEquals("Basic YWxpY2U6cHc=", id.headers().get("Authorization"));
    }

    @Test
    void headersAreUsedAsIs() throws Exception {
        Identity id = new Authenticator(new ApiClient("http://unused"), null)
                .authenticate(Identity.Role.OTHER, new ScanConfig.User(null, null, Map.of("X-Api-Key", "k")));
        assertEquals(Map.of("X-Api-Key", "k"), id.headers());
        assertEquals("other", id.name());
    }

    @Test
    void ambiguousOrMissingCredentialsAreRejected() {
        Authenticator auth = new Authenticator(new ApiClient("http://unused"), null);
        assertThrows(IllegalArgumentException.class, () -> auth.authenticate(Identity.Role.OWNER,
                new ScanConfig.User("a", "b", Map.of("X", "y"))));
        assertThrows(IllegalArgumentException.class, () -> auth.authenticate(Identity.Role.OWNER,
                new ScanConfig.User("a", null, null)));
    }

    @Test
    void loginFlowPostsCredentialsAndUsesTheToken() throws Exception {
        AtomicReference<String> received = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/login", ex -> {
            received.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] body = "{\"data\": {\"jwt\": \"tok-123\"}}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        try {
            ScanConfig.Login login = new ScanConfig.Login("POST /login", null,
                    json.readTree("{\"email\": \"{username}\", \"pw\": \"{password}\"}"), "$.data.jwt", "X-Token: {token}");
            Identity id = new Authenticator(new ApiClient("http://127.0.0.1:" + server.getAddress().getPort()), login)
                    .authenticate(Identity.Role.OWNER, new ScanConfig.User("a\"lice", "p\\w", null));

            assertEquals(Map.of("X-Token", "tok-123"), id.headers());
            assertEquals(Identity.Kind.TOKEN, id.kind());
            // Credentials with quotes and backslashes must still produce valid JSON.
            JsonNode sent = json.readTree(received.get());
            assertEquals("a\"lice", sent.get("email").asText());
            assertEquals("p\\w", sent.get("pw").asText());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void failedLoginIsAnError() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/login", ex -> {
            ex.sendResponseHeaders(401, -1);
            ex.close();
        });
        server.start();
        try {
            Authenticator auth = new Authenticator(new ApiClient("http://127.0.0.1:" + server.getAddress().getPort()),
                    new ScanConfig.Login("POST /login", null, null, null, null));
            IOException e = assertThrows(IOException.class,
                    () -> auth.authenticate(Identity.Role.OWNER, new ScanConfig.User("alice", "pw", null)));
            assertTrue(e.getMessage().contains("401"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void formLoginSendsUrlEncodedFields() throws Exception {
        AtomicReference<String> received = new AtomicReference<>();
        AtomicReference<String> contentType = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/token", ex -> {
            contentType.set(ex.getRequestHeaders().getFirst("Content-Type"));
            received.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] body = "{\"access_token\": \"t\", \"token_type\": \"bearer\"}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        try {
            ScanConfig.Login login = new ScanConfig.Login("POST /token", "form", null, "$.access_token", null);
            Identity id = new Authenticator(new ApiClient("http://127.0.0.1:" + server.getAddress().getPort()), login)
                    .authenticate(Identity.Role.OWNER, new ScanConfig.User("a@example.com", "p&w=1", null));
            assertEquals("application/x-www-form-urlencoded", contentType.get());
            assertEquals("username=a%40example.com&password=p%26w%3D1", received.get());
            assertEquals("Bearer t", id.headers().get("Authorization"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void proofCommandsNeverContainSecrets() {
        Identity basic = Identity.basic(Identity.Role.OTHER, "bob", "hunter2");
        assertEquals(" -u bob", basic.curlAuthArgs());
        Identity token = Identity.withHeaders(Identity.Role.OTHER, "bob", Identity.Kind.TOKEN,
                Map.of("Authorization", "Bearer super-secret"));
        assertFalse(token.curlAuthArgs().contains("super-secret"));
        assertEquals(" -H \"Authorization: $OTHER_AUTHORIZATION\"", token.curlAuthArgs());
        assertFalse(token.toString().contains("super-secret"));
    }
}
