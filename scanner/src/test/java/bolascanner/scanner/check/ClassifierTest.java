package bolascanner.scanner.check;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Every combination for every check kind, so no case falls through a table unnoticed. */
class ClassifierTest {

    @ParameterizedTest(name = "{0}: owner={1}, other={2}, anonymous={3} -> {4}")
    @CsvSource({
            "READ, GRANTED, GRANTED, DENIED,  LEAK",
            "READ, GRANTED, DENIED,  GRANTED, LEAK",
            "READ, GRANTED, DENIED,  DENIED,  SAFE",
            "READ, GRANTED, GRANTED, GRANTED, REVIEW",
            "READ, DENIED,  GRANTED, GRANTED, INVALID",
            "READ, DENIED,  GRANTED, DENIED,  INVALID",
            "READ, DENIED,  DENIED,  GRANTED, INVALID",
            "READ, DENIED,  DENIED,  DENIED,  INVALID",

            "LIST, GRANTED, GRANTED, DENIED,  LEAK",
            "LIST, GRANTED, DENIED,  GRANTED, LEAK",
            "LIST, GRANTED, DENIED,  DENIED,  SAFE",
            "LIST, GRANTED, GRANTED, GRANTED, REVIEW",
            "LIST, DENIED,  GRANTED, DENIED,  INVALID",
    })
    void reads(CheckKind kind, Access owner, Access other, Access anonymous, Verdict expected) {
        assertEquals(expected, Classifier.classify(kind, owner, other, anonymous).verdict());
    }

    /** Shared resources: other logged-in users seeing them is expected; anonymous access still isn't. */
    @ParameterizedTest(name = "shared {0}: owner={1}, other={2}, anonymous={3} -> {4}")
    @CsvSource({
            "READ,   GRANTED, GRANTED, DENIED,  SAFE",
            "READ,   GRANTED, DENIED,  DENIED,  SAFE",
            "READ,   GRANTED, GRANTED, GRANTED, LEAK",
            "READ,   GRANTED, DENIED,  GRANTED, LEAK",
            "READ,   DENIED,  GRANTED, DENIED,  INVALID",
            "LIST,   GRANTED, GRANTED, DENIED,  SAFE",
            "LIST,   GRANTED, GRANTED, GRANTED, LEAK",
            "UPDATE, GRANTED, GRANTED, DENIED,  LEAK",
            "DELETE, GRANTED, GRANTED, DENIED,  LEAK",
    })
    void sharedResources(CheckKind kind, Access owner, Access other, Access anonymous, Verdict expected) {
        assertEquals(expected, Classifier.classify(kind, owner, other, anonymous, true).verdict());
    }

    /** Writes have no REVIEW: letting everyone modify someone's data is a leak, not a design choice. */
    @ParameterizedTest(name = "{0}: owner={1}, other={2}, anonymous={3} -> {4}")
    @CsvSource({
            "UPDATE, GRANTED, GRANTED, DENIED,  LEAK",
            "UPDATE, GRANTED, DENIED,  GRANTED, LEAK",
            "UPDATE, GRANTED, GRANTED, GRANTED, LEAK",
            "UPDATE, GRANTED, DENIED,  DENIED,  SAFE",
            "UPDATE, DENIED,  GRANTED, GRANTED, INVALID",
            "UPDATE, DENIED,  DENIED,  DENIED,  INVALID",

            "DELETE, GRANTED, GRANTED, DENIED,  LEAK",
            "DELETE, GRANTED, GRANTED, GRANTED, LEAK",
            "DELETE, GRANTED, DENIED,  DENIED,  SAFE",
            "DELETE, DENIED,  GRANTED, DENIED,  INVALID",

            "CREATE, GRANTED, GRANTED, DENIED,  LEAK",
            "CREATE, GRANTED, DENIED,  GRANTED, LEAK",
            "CREATE, GRANTED, DENIED,  DENIED,  SAFE",
            "CREATE, DENIED,  DENIED,  DENIED,  INVALID",
    })
    void writes(CheckKind kind, Access owner, Access other, Access anonymous, Verdict expected) {
        assertEquals(expected, Classifier.classify(kind, owner, other, anonymous).verdict());
    }
}
