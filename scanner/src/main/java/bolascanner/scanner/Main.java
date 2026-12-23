package bolascanner.scanner;

import bolascanner.scanner.auth.Authenticator;
import bolascanner.scanner.auth.Identity;
import bolascanner.scanner.check.Verdict;
import bolascanner.scanner.config.ConfigLoader;
import bolascanner.scanner.config.ScanConfig;
import bolascanner.scanner.http.ApiClient;
import bolascanner.scanner.plan.ResourceInference;
import bolascanner.scanner.plan.ScanPlan;
import bolascanner.scanner.report.JsonReport;
import bolascanner.scanner.report.SarifReport;
import bolascanner.scanner.report.ScanReport;
import bolascanner.scanner.report.TextReport;
import bolascanner.scanner.run.ScanResult;
import bolascanner.scanner.run.ScanRunner;
import bolascanner.scanner.spec.ApiSpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.ConnectException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

@Command(
        name = "bola-scanner",
        mixinStandardHelpOptions = true,
        versionProvider = Main.Version.class,
        sortOptions = false,
        exitCodeOnInvalidInput = Main.EXIT_ERROR,
        description = {
                "Finds broken object level authorization (BOLA / IDOR) in an API.",
                "Creates objects as the owner, then tries to reach them as another user and anonymously.",
                ""
        },
        footer = {
                "",
                "Exit codes: 0 no leaks, 1 leak found, 2 scan error or invalid test.",
                "",
                "Examples:",
                "  bola-scanner --spec http://localhost:8080/v3/api-docs --owner alice:pw1 --other bob:pw2",
                "  bola-scanner --config bola.yml --allow-writes --json report.json"
        })
public final class Main implements Callable<Integer> {

    static final int EXIT_CLEAN = 0;
    static final int EXIT_LEAK = 1;
    static final int EXIT_ERROR = 2;

    @Option(names = "--config", paramLabel = "FILE", description = "bola.yml with auth, users and resource overrides")
    Path configFile;

    @Option(names = "--spec", paramLabel = "FILE|URL", description = "OpenAPI 3 spec (overrides 'spec' in the config)")
    String spec;

    @Option(names = "--base-url", paramLabel = "URL", description = "API base URL (default: config 'target', then the spec's first server)")
    String baseUrl;

    @Option(names = "--owner", paramLabel = "USER:PASS", description = "account that creates the objects")
    String ownerCredentials;

    @Option(names = "--other", paramLabel = "USER:PASS", description = "account that should NOT reach them")
    String otherCredentials;

    @Option(names = "--owner-header", paramLabel = "'NAME: VALUE'", description = "send this header as the owner instead of a password (repeatable)")
    List<String> ownerHeaders;

    @Option(names = "--other-header", paramLabel = "'NAME: VALUE'", description = "send this header as the other user (repeatable)")
    List<String> otherHeaders;

    @Option(names = "--login", paramLabel = "'POST /path'", description = "log in here with username/password and use the returned token (JSON body {username,password}, token at $.token)")
    String login;

    @Option(names = "--allow-writes", description = "also test PUT/PATCH/DELETE and nested creates; these change data on the target")
    boolean allowWrites;

    @Option(names = "--json", paramLabel = "FILE", description = "also write the report as JSON")
    Path jsonReport;

    @Option(names = "--sarif", paramLabel = "FILE", description = "also write SARIF 2.1.0 for GitHub code scanning")
    Path sarifReport;

    @Option(names = "--sarif-anchor", paramLabel = "FILE", description = "repo file SARIF results point at (default: the spec if it's a local file, else the config file)")
    Path sarifAnchor;

    @Option(names = {"-v", "--verbose"}, description = "log every request to stderr")
    boolean verbose;

    private PrintStream out = System.out;
    private PrintStream err = System.err;

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        Main main = new Main();
        main.out = out;
        main.err = err;
        CommandLine cli = new CommandLine(main)
                .setOut(new java.io.PrintWriter(out, true))
                .setErr(new java.io.PrintWriter(err, true))
                .setExecutionExceptionHandler((ex, cmd, parsed) -> {
                    err.println("error: " + (ex.getMessage() == null ? ex.toString() : ex.getMessage()));
                    return EXIT_ERROR;
                });
        return cli.execute(args);
    }

    @Override
    public Integer call() throws Exception {
        String startedAt = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
        ScanConfig config = configFile == null ? ScanConfig.empty() : new ConfigLoader().load(configFile);

        String specLocation = firstNonNull(spec, config.spec());
        if (specLocation == null) {
            throw new IllegalArgumentException("no spec given: use --spec or set 'spec' in the config file");
        }
        ApiSpec api = ApiSpec.load(resolveRelative(specLocation));
        String target = firstNonNull(baseUrl, config.target(), api.serverUrl().orElse(null));
        if (target == null) {
            throw new IllegalArgumentException("no base URL: use --base-url, set 'target' in the config, or add servers to the spec");
        }

        ScanConfig.User ownerUser = user("owner", ownerCredentials, ownerHeaders,
                config.users() == null ? null : config.users().owner());
        ScanConfig.User otherUser = user("other", otherCredentials, otherHeaders,
                config.users() == null ? null : config.users().other());
        if (ownerUser.username() != null && ownerUser.username().equals(otherUser.username())) {
            throw new IllegalArgumentException("the owner and other accounts must be different users");
        }

        ScanConfig.Login loginConfig = config.auth() == null ? null : config.auth().login();
        if (login != null) {
            loginConfig = loginConfig == null
                    ? new ScanConfig.Login(login, null, null, null, null)
                    : new ScanConfig.Login(login, loginConfig.format(), loginConfig.body(), loginConfig.token(),
                            loginConfig.header());
        }

        ApiClient client = new ApiClient(target);
        Authenticator auth = new Authenticator(client, loginConfig);
        Identity owner;
        Identity other;
        try {
            owner = auth.authenticate(Identity.Role.OWNER, ownerUser);
            other = auth.authenticate(Identity.Role.OTHER, otherUser);
        } catch (ConnectException e) {
            throw new IOException("can't reach " + target + " (is it running?)");
        }

        ScanPlan plan = new ResourceInference(api, config).plan();
        boolean writes = allowWrites || Boolean.TRUE.equals(config.allowWrites());
        ScanResult result;
        try {
            result = new ScanRunner(client, owner, other, writes, verbose ? err::println : msg -> { }).run(plan);
        } catch (ConnectException e) {
            throw new IOException("can't reach " + target + " (is it running?)");
        }

        ScanReport report = ScanReport.of(Version.get(), startedAt, target, specLocation, owner.name(),
                other.name(), writes, result);
        new TextReport(out).print(report);
        if (jsonReport != null) {
            new JsonReport().write(report, jsonReport);
            out.println("JSON report written to " + jsonReport);
        }
        if (sarifReport != null) {
            Path anchor = sarifAnchor != null ? sarifAnchor : defaultSarifAnchor(specLocation);
            List<String> lines = anchor != null && Files.isRegularFile(anchor) ? Files.readAllLines(anchor) : null;
            String uri = anchor == null ? null : relativeToWorkingDir(anchor);
            new SarifReport().write(report, sarifReport, uri, lines);
            out.println("SARIF report written to " + sarifReport);
        }
        return exitCode(result);
    }

    static int exitCode(ScanResult result) {
        if (result.count(Verdict.LEAK) > 0) {
            return EXIT_LEAK;
        }
        // An invalid test, or no tests at all, must not pass CI silently: nothing was really checked.
        if (result.count(Verdict.INVALID) > 0 || result.results().isEmpty()) {
            return EXIT_ERROR;
        }
        return EXIT_CLEAN;
    }

    private Path defaultSarifAnchor(String specLocation) {
        if (!specLocation.startsWith("http://") && !specLocation.startsWith("https://")) {
            return Path.of(resolveRelative(specLocation));
        }
        return configFile;
    }

    /** SARIF URIs are relative to the repository root; in CI that's the working directory. */
    private static String relativeToWorkingDir(Path p) {
        Path abs = p.toAbsolutePath().normalize();
        Path cwd = Path.of("").toAbsolutePath();
        return (abs.startsWith(cwd) ? cwd.relativize(abs) : abs).toString().replace('\\', '/');
    }

    /** Command-line credentials win over the config file. */
    private static ScanConfig.User user(String role, String credentials, List<String> headers, ScanConfig.User fromConfig) {
        if (credentials != null && headers != null && !headers.isEmpty()) {
            throw new IllegalArgumentException("--" + role + " and --" + role + "-header can't be combined");
        }
        if (credentials != null) {
            int colon = credentials.indexOf(':');
            if (colon <= 0) {
                throw new IllegalArgumentException("--" + role + " must look like user:password");
            }
            return new ScanConfig.User(credentials.substring(0, colon), credentials.substring(colon + 1), null);
        }
        if (headers != null && !headers.isEmpty()) {
            Map<String, String> map = new LinkedHashMap<>();
            for (String h : headers) {
                int colon = h.indexOf(':');
                if (colon <= 0) {
                    throw new IllegalArgumentException("--" + role + "-header must look like 'Name: value'");
                }
                map.put(h.substring(0, colon).trim(), h.substring(colon + 1).trim());
            }
            return new ScanConfig.User(null, null, map);
        }
        if (fromConfig == null) {
            throw new IllegalArgumentException("no " + role + " account: use --" + role + " user:password, --"
                    + role + "-header, or users." + role + " in the config file");
        }
        return fromConfig;
    }

    /** A spec path in the config file is relative to the config file, not the working directory. */
    private String resolveRelative(String location) {
        if (location.startsWith("http://") || location.startsWith("https://") || spec != null || configFile == null) {
            return location;
        }
        Path p = Path.of(location);
        if (p.isAbsolute()) {
            return location;
        }
        Path dir = configFile.toAbsolutePath().getParent();
        return dir == null ? location : dir.resolve(p).normalize().toString();
    }

    @SafeVarargs
    private static <T> T firstNonNull(T... values) {
        for (T v : values) {
            if (v != null) {
                return v;
            }
        }
        return null;
    }

    static final class Version implements CommandLine.IVersionProvider {
        static String get() {
            try (InputStream in = Main.class.getResourceAsStream("/bola-scanner.properties")) {
                Properties p = new Properties();
                if (in != null) {
                    p.load(in);
                }
                return p.getProperty("version", "dev");
            } catch (IOException e) {
                return "dev";
            }
        }

        @Override
        public String[] getVersion() {
            return new String[] {"bola-scanner " + get()};
        }
    }
}
