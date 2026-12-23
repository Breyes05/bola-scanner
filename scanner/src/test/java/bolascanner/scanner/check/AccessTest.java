package bolascanner.scanner.check;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class AccessTest {

    private static final String MARKER = "bola-0123456789ab";

    @Test
    void bodyContainingMarkerIsGranted() {
        assertEquals(Access.GRANTED, Access.ofBody("{\"id\":1,\"description\":\"" + MARKER + "\"}", MARKER));
    }

    @Test
    void status200WithErrorMessageIsDenied() {
        // e.g. an API that wraps errors in a 200 response
        assertEquals(Access.DENIED, Access.ofBody("{\"error\":\"not your invoice\"}", MARKER));
    }

    @Test
    void emptyOrMissingBodyIsDenied() {
        assertEquals(Access.DENIED, Access.ofBody("", MARKER));
        assertEquals(Access.DENIED, Access.ofBody(null, MARKER));
    }

    @Test
    void blankMarkerIsRejected() {
        // An empty marker would match every body and report leaks everywhere.
        assertThrows(IllegalArgumentException.class, () -> Access.ofBody("anything", ""));
    }
}
