package bolascanner.scanner.check;

import static bolascanner.scanner.check.Access.DENIED;
import static bolascanner.scanner.check.Access.GRANTED;

/**
 * Turns what the owner, another user and an anonymous caller managed to do into a verdict.
 *
 * <p>Reads (READ, LIST):
 * <pre>
 * owner    other    anonymous   verdict
 * GRANTED  GRANTED  DENIED      LEAK     another user can read the owner's object
 * GRANTED  DENIED   GRANTED     LEAK     readable without logging in
 * GRANTED  DENIED   DENIED      SAFE
 * GRANTED  GRANTED  GRANTED     REVIEW   public on purpose, or missing auth
 * DENIED   any      any         INVALID
 * </pre>
 *
 * <p>Writes (UPDATE, DELETE, CREATE) have no REVIEW row. Public read access is common and often
 * intended. Letting anyone change someone else's data almost never is, so any non-owner write is a leak.
 */
public final class Classifier {

    private Classifier() {
    }

    public static Classification classify(CheckKind kind, Access owner, Access other, Access anonymous) {
        if (owner == DENIED) {
            return new Classification(Verdict.INVALID, kind.isWrite()
                    ? "the owner's own " + kind.name().toLowerCase() + " didn't take effect, so this test proves nothing"
                    : "the owner could not read their own object, so this test proves nothing");
        }
        return kind.isWrite() ? classifyWrite(kind, other, anonymous) : classifyRead(kind, other, anonymous);
    }

    private static Classification classifyRead(CheckKind kind, Access other, Access anonymous) {
        String what = kind == CheckKind.LIST ? "the owner's object in this list" : "the owner's object";
        if (other == GRANTED && anonymous == GRANTED) {
            return new Classification(Verdict.REVIEW,
                    "everyone, including anonymous callers, can see " + what
                            + ": intentionally public or missing authentication");
        }
        if (other == GRANTED) {
            return new Classification(Verdict.LEAK, "another user can see " + what);
        }
        if (anonymous == GRANTED) {
            // If it were meant to be public the other user would see it too, so this is a broken auth rule.
            return new Classification(Verdict.LEAK,
                    "anonymous callers can see " + what + ", but another logged-in user can't");
        }
        return new Classification(Verdict.SAFE, "only the owner can see it");
    }

    private static Classification classifyWrite(CheckKind kind, Access other, Access anonymous) {
        String action = switch (kind) {
            case UPDATE -> "modify the owner's object";
            case DELETE -> "delete the owner's object";
            case CREATE -> "create objects inside the owner's parent object";
            default -> throw new IllegalArgumentException(kind + " is not a write");
        };
        if (other == GRANTED && anonymous == GRANTED) {
            return new Classification(Verdict.LEAK, "another user and anonymous callers can " + action);
        }
        if (other == GRANTED) {
            return new Classification(Verdict.LEAK, "another user can " + action);
        }
        if (anonymous == GRANTED) {
            return new Classification(Verdict.LEAK, "anonymous callers can " + action);
        }
        return new Classification(Verdict.SAFE, "only the owner can " + action.replace("the owner's", "their"));
    }
}
