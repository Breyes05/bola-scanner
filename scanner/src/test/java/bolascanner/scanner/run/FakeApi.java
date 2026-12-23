package bolascanner.scanner.run;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A tiny in-memory "things" API with switchable flaws, so the scan logic can be tested without
 * starting Spring. Users: alice/a and bob/b over HTTP Basic.
 */
final class FakeApi implements AutoCloseable {

    static final String SPEC = """
            openapi: 3.0.3
            info: {title: fake, version: '1'}
            paths:
              /things:
                post:
                  requestBody:
                    content:
                      application/json:
                        schema: {$ref: '#/components/schemas/ThingRequest'}
                  responses: {'201': {description: created}}
                get:
                  responses: {'200': {description: ok}}
              /things/{id}:
                get:
                  parameters: [{name: id, in: path, required: true, schema: {type: integer}}]
                  responses: {'200': {description: ok}}
                put:
                  parameters: [{name: id, in: path, required: true, schema: {type: integer}}]
                  requestBody:
                    content:
                      application/json:
                        schema: {$ref: '#/components/schemas/ThingRequest'}
                  responses: {'200': {description: ok}}
                delete:
                  parameters: [{name: id, in: path, required: true, schema: {type: integer}}]
                  responses: {'204': {description: deleted}}
              /lookup:
                get:
                  parameters: [{name: thingId, in: query, required: true, schema: {type: integer}}]
                  responses: {'200': {description: ok}}
            components:
              schemas:
                ThingRequest:
                  type: object
                  required: [name]
                  properties:
                    name: {type: string, maxLength: 100}
            """;

    // Flaws and quirks, all off by default (a correct API).
    boolean readIgnoresOwner;
    boolean listIgnoresOwner;
    boolean updateIgnoresOwner;
    boolean deleteIgnoresOwner;
    boolean readIsPublic;
    /** Denials come back as 200 {"error": ...}: status codes can't be trusted. */
    boolean errorsAs200;
    /** Applies other users' updates but still answers 403, so only verification catches it. */
    boolean updateLiesAboutStatus;
    /** Create returns no body, only a Location header. */
    boolean idOnlyInLocation;
    /** Create returns only {"link": "/lookup?thingId=7"}. */
    boolean idOnlyInLink;
    /** GET /lookup?thingId= skips the ownership check. */
    boolean lookupIgnoresOwner;

    private record Thing(String id, String owner, String name) {
    }

    private final ObjectMapper json = new ObjectMapper();
    private final Map<String, Thing> things = new ConcurrentHashMap<>();
    private final AtomicInteger ids = new AtomicInteger();
    private final HttpServer server;

    FakeApi() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/things", this::handle);
        server.createContext("/lookup", this::lookup);
        server.start();
    }

    String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    /** Adds an object directly, as if the owner had created it some other way. Returns its ID. */
    String seed(String owner, String name) {
        Thing t = new Thing(String.valueOf(ids.incrementAndGet()), owner, name);
        things.put(t.id(), t);
        return t.id();
    }

    private void lookup(HttpExchange ex) throws IOException {
        try (ex) {
            String user = user(ex);
            if (user == null) {
                send(ex, 401, "{\"error\":\"login required\"}");
                return;
            }
            String query = ex.getRequestURI().getQuery();
            String id = query != null && query.startsWith("thingId=") ? query.substring("thingId=".length()) : null;
            Thing t = id == null ? null : things.get(id);
            if (t != null && (t.owner().equals(user) || lookupIgnoresOwner)) {
                send(ex, 200, toJson(t).toString());
            } else {
                deny(ex);
            }
        }
    }

    private void handle(HttpExchange ex) throws IOException {
        try (ex) {
            String user = user(ex);
            String[] parts = ex.getRequestURI().getPath().split("/"); // ["", "things", id?]
            String id = parts.length > 2 ? parts[2] : null;
            String method = ex.getRequestMethod();

            if (user == null && !(readIsPublic && method.equals("GET"))) {
                send(ex, 401, "{\"error\":\"login required\"}");
                return;
            }
            if (id == null && method.equals("POST")) {
                JsonNode body = json.readTree(ex.getRequestBody());
                Thing t = new Thing(String.valueOf(ids.incrementAndGet()), user, body.path("name").asText());
                things.put(t.id(), t);
                if (idOnlyInLink) {
                    send(ex, 201, "{\"link\": \"/lookup?thingId=" + t.id() + "\"}");
                } else if (idOnlyInLocation) {
                    ex.getResponseHeaders().add("Location", "/things/" + t.id());
                    send(ex, 201, "");
                } else {
                    send(ex, 201, toJson(t).toString());
                }
                return;
            }
            if (id == null && method.equals("GET")) {
                ArrayNode list = json.createArrayNode();
                things.values().stream()
                        .filter(t -> listIgnoresOwner || readIsPublic || t.owner().equals(user))
                        .forEach(t -> list.add(toJson(t)));
                send(ex, 200, list.toString());
                return;
            }

            Thing t = things.get(id);
            boolean mine = t != null && t.owner().equals(user);
            switch (method) {
                case "GET" -> {
                    if (t != null && (mine || readIgnoresOwner || readIsPublic)) {
                        send(ex, 200, toJson(t).toString());
                    } else {
                        deny(ex);
                    }
                }
                case "PUT" -> {
                    JsonNode body = json.readTree(ex.getRequestBody());
                    if (t != null && (mine || updateIgnoresOwner)) {
                        Thing updated = new Thing(t.id(), t.owner(), body.path("name").asText());
                        things.put(id, updated);
                        if (updateLiesAboutStatus && !mine) {
                            send(ex, 403, "{\"error\":\"forbidden\"}");
                        } else {
                            send(ex, 200, toJson(updated).toString());
                        }
                    } else {
                        deny(ex);
                    }
                }
                case "DELETE" -> {
                    if (t != null && (mine || deleteIgnoresOwner)) {
                        things.remove(id);
                        send(ex, 204, "");
                    } else {
                        deny(ex);
                    }
                }
                default -> send(ex, 405, "");
            }
        }
    }

    private void deny(HttpExchange ex) throws IOException {
        if (errorsAs200) {
            send(ex, 200, "{\"error\":\"not found\"}");
        } else {
            send(ex, 404, "{\"error\":\"not found\"}");
        }
    }

    private ObjectNode toJson(Thing t) {
        return json.createObjectNode().put("id", Integer.parseInt(t.id())).put("owner", t.owner()).put("name", t.name());
    }

    private static String user(HttpExchange ex) {
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        if (auth == null || !auth.startsWith("Basic ")) {
            return null;
        }
        String decoded = new String(Base64.getDecoder().decode(auth.substring(6)), StandardCharsets.UTF_8);
        return switch (decoded) {
            case "alice:a" -> "alice";
            case "bob:b" -> "bob";
            default -> null;
        };
    }

    private static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            ex.getResponseBody().write(bytes);
        }
    }
}
