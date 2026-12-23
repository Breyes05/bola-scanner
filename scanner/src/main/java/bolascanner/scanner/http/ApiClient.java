package bolascanner.scanner.http;

import bolascanner.scanner.auth.Identity;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/** The scanner's only view of the target: plain HTTP. */
public class ApiClient {

    private final HttpClient http = HttpClient.newBuilder()
            // HTTP/1.1 only. The JDK default tries an h2c upgrade on plain http://, which some servers
            // (uvicorn, so most FastAPI apps) reject with "400 Invalid HTTP request received".
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    private final String baseUrl;

    public ApiClient(String baseUrl) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
    }

    public String baseUrl() {
        return baseUrl;
    }

    /**
     * Sends a request. {@code pathAndQuery} is already filled in and encoded, e.g. "/invoices/7?x=1".
     * A JSON body is sent when {@code jsonBody} is non-null.
     */
    public HttpResult send(String method, String pathAndQuery, Identity identity, String jsonBody)
            throws IOException, InterruptedException {
        return send(method, pathAndQuery, identity, jsonBody, "application/json");
    }

    /** Like {@link #send(String, String, Identity, String)} with an explicit body content type. */
    public HttpResult send(String method, String pathAndQuery, Identity identity, String body, String contentType)
            throws IOException, InterruptedException {
        URI uri = URI.create(baseUrl + (pathAndQuery.startsWith("/") ? pathAndQuery : "/" + pathAndQuery));
        HttpRequest.Builder request = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(15))
                .header("Accept", "application/json");
        identity.headers().forEach(request::header);
        if (body == null) {
            request.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            request.header("Content-Type", contentType)
                    .method(method, HttpRequest.BodyPublishers.ofString(body));
        }
        HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        return new HttpResult(method, uri, identity, body, response.statusCode(),
                response.headers().map(), response.body());
    }
}
