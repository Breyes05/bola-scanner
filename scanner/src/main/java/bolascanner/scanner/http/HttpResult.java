package bolascanner.scanner.http;

import bolascanner.scanner.auth.Identity;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** One request the scanner sent and what came back. */
public record HttpResult(
        String method,
        URI uri,
        Identity identity,
        String requestBody,
        int status,
        Map<String, List<String>> headers,
        String body) {

    public boolean isSuccess() {
        return status >= 200 && status < 300;
    }

    public Optional<String> header(String name) {
        return headers.entrySet().stream()
                .filter(e -> e.getKey().equalsIgnoreCase(name) && !e.getValue().isEmpty())
                .map(e -> e.getValue().get(0))
                .findFirst();
    }

    /** A curl command that repeats this request. Secrets are replaced by prompts or shell variables. */
    public String toCurl() {
        StringBuilder sb = new StringBuilder("curl -i -X ").append(method).append(identity.curlAuthArgs());
        if (requestBody != null) {
            sb.append(" -H 'Content-Type: application/json' -d '").append(requestBody.replace("'", "'\\''")).append('\'');
        }
        return sb.append(" '").append(uri).append('\'').toString();
    }

    public String bodySnippet() {
        if (body == null) {
            return "";
        }
        String oneLine = body.replaceAll("\\s+", " ").trim();
        return oneLine.length() <= 200 ? oneLine : oneLine.substring(0, 200) + "...";
    }
}
