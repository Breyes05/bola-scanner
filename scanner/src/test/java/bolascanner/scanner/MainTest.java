package bolascanner.scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import bolascanner.scanner.check.Access;
import bolascanner.scanner.check.CheckKind;
import bolascanner.scanner.check.Classification;
import bolascanner.scanner.check.Verdict;
import bolascanner.scanner.run.CheckResult;
import bolascanner.scanner.run.Observation;
import bolascanner.scanner.run.ScanResult;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class MainTest {

    private static ScanResult with(Verdict... verdicts) {
        Observation o = new Observation("x", "GET", "http://x/1", 200, Access.GRANTED);
        List<CheckResult> results = Arrays.stream(verdicts)
                .map(v -> new CheckResult("r", CheckKind.READ, "GET /x/{id}", o, o, o, new Classification(v, "t"), null, null))
                .toList();
        return new ScanResult(results, List.of());
    }

    @Test
    void exitCodes() {
        assertEquals(Main.EXIT_LEAK, Main.exitCode(with(Verdict.SAFE, Verdict.LEAK)));
        assertEquals(Main.EXIT_CLEAN, Main.exitCode(with(Verdict.SAFE, Verdict.REVIEW)));
        assertEquals(Main.EXIT_ERROR, Main.exitCode(with(Verdict.SAFE, Verdict.INVALID)), "invalid must not pass");
        assertEquals(Main.EXIT_LEAK, Main.exitCode(with(Verdict.INVALID, Verdict.LEAK)), "a leak outranks invalid");
        assertEquals(Main.EXIT_ERROR, Main.exitCode(with()), "nothing tested must not pass");
    }

    @Test
    void usageErrorsExitWith2() {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        PrintStream errStream = new PrintStream(err, true);
        assertEquals(Main.EXIT_ERROR, Main.run(new String[] {"--no-such-flag"}, System.out, errStream));
        assertEquals(Main.EXIT_ERROR, Main.run(new String[] {"--owner", "a:b"}, System.out, errStream));
        assertTrue(err.toString().contains("no spec given"), err.toString());
    }
}
