package bolascanner.scanner.run;

import bolascanner.scanner.check.Access;
import bolascanner.scanner.http.HttpResult;

/**
 * What one identity's request returned, and what it achieved. For writes, {@code status} is the
 * write request's status and {@code access} comes from the owner's follow-up check.
 */
public record Observation(String identity, String method, String url, int status, Access access) {

    static Observation of(HttpResult request, Access access) {
        return new Observation(request.identity().name(), request.method(), request.uri().toString(),
                request.status(), access);
    }
}
