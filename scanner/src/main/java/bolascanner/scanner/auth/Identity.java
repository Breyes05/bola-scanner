package bolascanner.scanner.auth;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Who a request is sent as, after authentication: a role (owner, other, anonymous), a display name,
 * and the headers to send. Secrets live only in {@code headers} and are never printed.
 */
public record Identity(Role role, String name, Kind kind, Map<String, String> headers) {

    public enum Role {
        OWNER, OTHER, ANONYMOUS;

        public String label() {
            return name().toLowerCase();
        }
    }

    /** How the identity authenticates. It decides how the proof command is written. */
    public enum Kind {
        BASIC, TOKEN, HEADERS, NONE
    }

    public static final Identity ANONYMOUS = new Identity(Role.ANONYMOUS, "anonymous", Kind.NONE, Map.of());

    public Identity {
        headers = Map.copyOf(headers);
    }

    public static Identity basic(Role role, String username, String password) {
        String token = Base64.getEncoder()
                .encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8));
        return new Identity(role, username, Kind.BASIC, Map.of("Authorization", "Basic " + token));
    }

    public static Identity withHeaders(Role role, String name, Kind kind, Map<String, String> headers) {
        return new Identity(role, name, kind, new LinkedHashMap<>(headers));
    }

    /**
     * curl arguments that reproduce this identity without revealing its secret: {@code -u alice} makes
     * curl prompt for the password; tokens become shell variables like {@code $OTHER_AUTHORIZATION}.
     */
    public String curlAuthArgs() {
        return switch (kind) {
            case NONE -> "";
            case BASIC -> " -u " + name;
            case TOKEN, HEADERS -> {
                StringBuilder sb = new StringBuilder();
                for (String header : headers.keySet()) {
                    String var = role.name() + "_" + header.toUpperCase().replaceAll("[^A-Z0-9]", "_");
                    sb.append(" -H \"").append(header).append(": $").append(var).append('"');
                }
                yield sb.toString();
            }
        };
    }

    @Override
    public String toString() {
        return "Identity[" + role.label() + ", " + name + ", " + kind + "]"; // never the headers
    }
}
