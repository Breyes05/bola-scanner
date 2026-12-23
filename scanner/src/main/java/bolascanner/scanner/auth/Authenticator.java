package bolascanner.scanner.auth;

import bolascanner.scanner.config.ScanConfig;
import bolascanner.scanner.http.ApiClient;
import bolascanner.scanner.http.HttpResult;
import bolascanner.scanner.util.JsonPath;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.Map;

/**
 * Turns a configured user into an {@link Identity}:
 * <ul>
 *   <li>fixed headers are used as-is</li>
 *   <li>username + password with a login flow configured: log in and use the returned token</li>
 *   <li>username + password otherwise: HTTP Basic</li>
 * </ul>
 */
public final class Authenticator {

    public static final String DEFAULT_LOGIN_BODY = "{\"username\": \"{username}\", \"password\": \"{password}\"}";
    public static final String DEFAULT_TOKEN_PATH = "$.token";
    public static final String DEFAULT_TOKEN_HEADER = "Authorization: Bearer {token}";

    private final ApiClient api;
    private final ScanConfig.Login login;
    private final ObjectMapper json = new ObjectMapper();

    public Authenticator(ApiClient api, ScanConfig.Login login) {
        this.api = api;
        this.login = login;
    }

    public Identity authenticate(Identity.Role role, ScanConfig.User user) throws IOException, InterruptedException {
        if (user == null) {
            throw new IllegalArgumentException("no credentials given for the " + role.label() + " account");
        }
        boolean hasHeaders = user.headers() != null && !user.headers().isEmpty();
        boolean hasPassword = user.username() != null && user.password() != null;
        if (hasHeaders && hasPassword) {
            throw new IllegalArgumentException(role.label() + " account: give either headers or username/password, not both");
        }
        if (hasHeaders) {
            String name = user.username() != null ? user.username() : role.label();
            return Identity.withHeaders(role, name, Identity.Kind.HEADERS, user.headers());
        }
        if (!hasPassword) {
            throw new IllegalArgumentException(role.label() + " account needs a username and password, or headers");
        }
        if (login == null) {
            return Identity.basic(role, user.username(), user.password());
        }
        return logIn(role, user.username(), user.password());
    }

    private Identity logIn(Identity.Role role, String username, String password)
            throws IOException, InterruptedException {
        String[] request = (login.request() == null ? "" : login.request()).trim().split("\\s+", 2);
        if (request.length != 2) {
            throw new IllegalArgumentException("auth.login.request must look like 'POST /auth/login'");
        }
        JsonNode template = login.body() != null ? login.body() : json.readTree(DEFAULT_LOGIN_BODY);
        JsonNode body = render(template.deepCopy(), username, password);
        String format = login.format() == null ? "json" : login.format().toLowerCase();

        HttpResult response = switch (format) {
            case "json" -> api.send(request[0].toUpperCase(), request[1], Identity.ANONYMOUS,
                    json.writeValueAsString(body));
            case "form" -> api.send(request[0].toUpperCase(), request[1], Identity.ANONYMOUS, formEncode(body),
                    "application/x-www-form-urlencoded");
            default -> throw new IllegalArgumentException("auth.login.format must be 'json' or 'form', not '" + format + "'");
        };
        if (!response.isSuccess()) {
            throw new IOException("login as " + username + " failed: " + login.request() + " returned "
                    + response.status() + " " + response.bodySnippet());
        }
        String tokenPath = login.token() != null ? login.token() : DEFAULT_TOKEN_PATH;
        JsonNode responseJson;
        try {
            responseJson = json.readTree(response.body());
        } catch (IOException e) {
            throw new IOException("login as " + username + ": response is not JSON");
        }
        String token = JsonPath.compile(tokenPath).read(responseJson)
                .map(JsonNode::asText)
                .orElseThrow(() -> new IOException("login as " + username + ": no token at " + tokenPath + " in the response"));

        String headerTemplate = login.header() != null ? login.header() : DEFAULT_TOKEN_HEADER;
        int colon = headerTemplate.indexOf(':');
        if (colon <= 0) {
            throw new IllegalArgumentException("auth.login.header must look like 'Name: value {token}'");
        }
        String name = headerTemplate.substring(0, colon).trim();
        String value = headerTemplate.substring(colon + 1).trim().replace("{token}", token);
        return Identity.withHeaders(role, username, Identity.Kind.TOKEN, Map.of(name, value));
    }

    /** {"username": "a", "password": "b"} becomes username=a&password=b. Only flat objects make sense here. */
    static String formEncode(JsonNode body) {
        if (!body.isObject()) {
            throw new IllegalArgumentException("auth.login.body must be an object when format is 'form'");
        }
        StringBuilder sb = new StringBuilder();
        body.fields().forEachRemaining(e -> {
            if (!sb.isEmpty()) {
                sb.append('&');
            }
            String value = e.getValue().isValueNode() ? e.getValue().asText() : e.getValue().toString();
            sb.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8)).append('=')
                    .append(URLEncoder.encode(value, StandardCharsets.UTF_8));
        });
        return sb.toString();
    }

    /** Replaces {username} and {password} in every string value. Done on the JSON tree, so escaping is correct. */
    static JsonNode render(JsonNode node, String username, String password) {
        if (node.isTextual()) {
            return TextNode.valueOf(node.asText().replace("{username}", username).replace("{password}", password));
        }
        if (node instanceof ObjectNode object) {
            Iterator<Map.Entry<String, JsonNode>> fields = object.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> e = fields.next();
                e.setValue(render(e.getValue(), username, password));
            }
        } else if (node instanceof ArrayNode array) {
            for (int i = 0; i < array.size(); i++) {
                array.set(i, render(array.get(i), username, password));
            }
        }
        return node;
    }
}
