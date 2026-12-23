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
 *   posts:
 *     shared: true            # visible to all logged-in users by design
 *   vehicles:
 *     existing: {request: GET /vehicles, id: "$[0].id", marker: "$[0].vin"}
 *     endpoints:
 *       - GET /vehicles/{id}/location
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

    /**
     * For objects the scanner can't create itself (e.g. ones that need an emailed code): the owner sends
     * {@code request}, and the object's ID and a value that identifies it are read from the response.
     *
     * @param request e.g. "GET /vehicles"
     * @param id      JSON path to the object's ID, e.g. "$[0].id"
     * @param marker  JSON path to a value unique to the owner's object, e.g. "$[0].vin": it plays the
     *                role of the marker, so it must be distinctive (at least 8 characters)
     */
    public record Existing(String request, String id, String marker) {
    }

    /** Either username + password (Basic, or the login flow when configured) or fixed headers. */
    public record User(String username, String password, Map<String, String> headers) {
    }

    /**
     * Fixes or extends what the scanner inferred for one resource.
     *
     * @param create      the POST that creates it, e.g. "POST /invoices"
     * @param id          JSON path to the new object's ID in the create response, default: auto-detect
     * @param idPattern   regex whose first group extracts the ID from the value at {@code id} (or from
     *                    the whole response), for IDs inside links such as "/reports?report_id=7"
     * @param markerField request field to carry the marker, default: auto-detect
     * @param parent      name of the parent resource, for nested paths the scanner can't link itself
     * @param shared      objects are meant to be visible to every logged-in user (forum posts, a product
     *                    catalog): another user seeing them is expected, anonymous access is still a leak,
     *                    and writes are still owner-only
     * @param existing    test an object the owner already has instead of creating one
     * @param body        fixed values for request body fields the scanner can't invent (e.g. the owner's
     *                    VIN), merged into every body it sends for this resource
     * @param endpoints   extra endpoints that operate on this resource, e.g. "GET /safe/invoices/{id}",
     *                    or with the ID in the query string: "GET /reports?report_id={id}"
     */
    public record ResourceOverride(
            String create, String id, String idPattern, String markerField, String parent, Boolean shared,
            Existing existing, Map<String, JsonNode> body, List<String> endpoints) {

        public ResourceOverride {
            body = body == null ? Map.of() : body;
            endpoints = endpoints == null ? List.of() : endpoints;
        }
    }
}
