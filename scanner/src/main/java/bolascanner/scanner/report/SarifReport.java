package bolascanner.scanner.report;

import bolascanner.scanner.check.CheckKind;
import bolascanner.scanner.check.Verdict;
import bolascanner.scanner.run.CheckResult;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;

/**
 * SARIF 2.1.0 output, the format GitHub code scanning reads. LEAKs become errors and REVIEWs become
 * notes. SAFE and INVALID results aren't findings.
 *
 * <p>Code scanning needs every result to point at a file in the repository, but a black-box scan has
 * no source line. Results point at the endpoint's line in the OpenAPI spec when it's a local file, or
 * at another anchor file (the config) otherwise.
 */
public final class SarifReport {

    private static final String SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
    private static final String INFO_URI = "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/";

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * @param anchor file results point at, relative to the repository root (null: "openapi.json")
     * @param anchorLines contents of the anchor file, used to find each endpoint's line (may be null)
     */
    public void write(ScanReport report, Path file, String anchor, List<String> anchorLines) throws IOException {
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        mapper.writeValue(file.toFile(), build(report, anchor, anchorLines));
    }

    ObjectNode build(ScanReport report, String anchor, List<String> anchorLines) {
        ObjectNode root = mapper.createObjectNode();
        root.put("$schema", SCHEMA);
        root.put("version", "2.1.0");
        ObjectNode run = root.putArray("runs").addObject();

        ObjectNode driver = run.putObject("tool").putObject("driver");
        driver.put("name", "bola-scanner");
        driver.put("semanticVersion", report.version());
        driver.put("informationUri", INFO_URI);
        ArrayNode rules = driver.putArray("rules");
        for (CheckKind kind : EnumSet.allOf(CheckKind.class)) {
            rule(rules.addObject(), kind);
        }
        rulePublic(rules.addObject());

        ArrayNode results = run.putArray("results");
        for (CheckResult r : report.results()) {
            Verdict v = r.classification().verdict();
            if (v == Verdict.LEAK || v == Verdict.REVIEW) {
                result(results.addObject(), r, anchor == null ? "openapi.json" : anchor, anchorLines);
            }
        }

        ObjectNode invocation = run.putArray("invocations").addObject();
        invocation.put("executionSuccessful", report.summary().invalid() == 0);
        invocation.put("startTimeUtc", report.startedAt());
        return root;
    }

    private static String ruleId(CheckKind kind) {
        return "bola/" + kind.name().toLowerCase();
    }

    private static void rule(ObjectNode rule, CheckKind kind) {
        String what = switch (kind) {
            case READ -> "read another user's object";
            case LIST -> "list another user's objects";
            case UPDATE -> "modify another user's object";
            case DELETE -> "delete another user's object";
            case CREATE -> "create objects inside another user's object";
        };
        rule.put("id", ruleId(kind));
        rule.put("name", "BrokenObjectLevelAuthorization" + capitalize(kind.name().toLowerCase()));
        rule.putObject("shortDescription").put("text", "A user can " + what);
        rule.putObject("fullDescription").put("text", "The endpoint doesn't check that the caller owns the object. "
                + "Confirmed at runtime with two accounts: a non-owner managed to " + what + ".");
        rule.put("helpUri", INFO_URI);
        rule.putObject("help").put("text", "Check ownership on every request, for example by looking objects up by "
                + "ID and owner together, and return 404 for objects the caller doesn't own.");
        rule.putObject("defaultConfiguration").put("level", "error");
        ObjectNode props = rule.putObject("properties");
        props.putArray("tags").add("security").add("external/cwe/cwe-639").add("owasp-api-2023/API1");
        // GitHub maps security-severity to Critical/High/Medium/Low. Writes are worse than reads.
        props.put("security-severity", kind.isWrite() ? "8.1" : "7.5");
        props.put("precision", "high");
    }

    private static void rulePublic(ObjectNode rule) {
        rule.put("id", "bola/public-read");
        rule.put("name", "PubliclyReadableObject");
        rule.putObject("shortDescription").put("text", "Anyone, including anonymous callers, can read the object");
        rule.putObject("fullDescription").put("text", "Every identity, including an anonymous caller, could read the "
                + "owner's object. This may be intended (public content) or missing authentication.");
        rule.put("helpUri", INFO_URI);
        rule.putObject("defaultConfiguration").put("level", "note");
        ObjectNode props = rule.putObject("properties");
        props.putArray("tags").add("security").add("external/cwe/cwe-639");
        props.put("security-severity", "4.0");
        props.put("precision", "medium");
    }

    private void result(ObjectNode result, CheckResult r, String anchor, List<String> anchorLines) {
        boolean leak = r.classification().verdict() == Verdict.LEAK;
        result.put("ruleId", leak ? ruleId(r.kind()) : "bola/public-read");
        result.put("level", leak ? "error" : "note");

        StringBuilder text = new StringBuilder(r.endpoint()).append(": ").append(r.classification().reason()).append('.');
        if (r.evidence() != null) {
            text.append(" Evidence: ").append(r.evidence()).append('.');
        }
        if (r.proof() != null) {
            text.append(" Reproduce: ").append(r.proof());
        }
        result.putObject("message").put("text", text.toString());

        ObjectNode physical = result.putArray("locations").addObject().putObject("physicalLocation");
        physical.putObject("artifactLocation").put("uri", anchor);
        physical.putObject("region").put("startLine", lineOf(r.endpoint(), anchorLines));

        // Stable across runs, so GitHub tracks one alert per endpoint and check instead of a new one each scan.
        result.putObject("partialFingerprints").put("bolaFinding/v1", sha256(r.kind() + " " + r.endpoint()));

        ObjectNode props = result.putObject("properties");
        props.put("endpoint", r.endpoint());
        props.put("check", r.kind().name());
        if (r.proof() != null) {
            props.put("proof", r.proof());
        }
    }

    /** The line declaring the endpoint's path in a JSON or YAML spec, or 1 if it can't be found. */
    static int lineOf(String endpoint, List<String> lines) {
        if (lines == null) {
            return 1;
        }
        String path = endpoint.substring(endpoint.indexOf(' ') + 1);
        for (int i = 0; i < lines.size(); i++) {
            String t = lines.get(i).trim();
            if (t.startsWith("\"" + path + "\"") || t.startsWith(path + ":") || t.startsWith("'" + path + "'")) {
                return i + 1;
            }
        }
        return 1;
    }

    private static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String capitalize(String s) {
        return Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
