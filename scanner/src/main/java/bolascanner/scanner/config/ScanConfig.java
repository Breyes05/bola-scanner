package bolascanner.scanner.config;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;
import java.util.Map;

/**
 * Contents of a bola.yml file. Every field is optional. Command-line flags override it.
 *
 * <pre>
 * target: http://localhost:8080
 * spec: http://localhost:8080/v3/api-docs
 * auth:
 *   login:
 *     request: POST /auth/login
 *     format: json            # or form
 *     body: {"username": "{username}", "password": "{password}"}
 *     token: $.token
 *     header: "Authorization: Bearer {token}"
 * users:
 *   owner: {username: alice, password: "${ALICE_PASSWORD}"}
 *   other: {headers: {Authorization: "Bearer ${BOB_TOKEN}"}}
 * resources:
 *   invoices:
 *     create: POST /invoices
 *     endpoints:
 *       - GET /safe/invoices/{id}
 * skip:
 *   - DELETE /account
 * </pre>
 */
public record ScanConfig(
        String target,
        String spec,
        Auth auth,
        Users users,
        Map<String, ResourceOverride> resources,
        List<String> skip,
        Boolean allowWrites) {

    public static ScanConfig empty() {
        return new ScanConfig(null, null, null, null, null, null, null);
    }

    public ScanConfig {
        resources = resources == null ? Map.of() : resources;
        skip = skip == null ? List.of() : skip;
    }

    public record Auth(Login login) {
    }

    /**
     * How to exchange a username and password for a token.
     *
     * @param format "json" (default) or "form" for application/x-www-form-urlencoded logins, such as
     *               FastAPI's OAuth2PasswordRequestForm
     */
    public record Login(String request, String format, JsonNode body, String token, String header) {
    }

    public record Users(User owner, User other) {
    }

    /** Either username + password (Basic, or the login flow when configured) or fixed headers. */
    public record User(String username, String password, Map<String, String> headers) {
    }

    /**
     * Fixes or extends what the scanner inferred for one resource.
     *
     * @param create      the POST that creates it, e.g. "POST /invoices"
     * @param id          JSON path to the new object's ID in the create response, default: auto-detect
     * @param markerField request field to carry the marker, default: auto-detect
     * @param parent      name of the parent resource, for nested paths the scanner can't link itself
     * @param endpoints   extra endpoints that operate on this resource, e.g. "GET /safe/invoices/{id}"
     */
    public record ResourceOverride(
            String create, String id, String markerField, String parent, List<String> endpoints) {

        public ResourceOverride {
            endpoints = endpoints == null ? List.of() : endpoints;
        }
    }
}
