package bolascanner.scanner.config;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads bola.yml (YAML or JSON). {@code ${VAR}} and {@code ${VAR:-default}} are replaced from the
 * environment, so secrets stay out of the file and can come from CI secrets.
 */
public final class ConfigLoader {

    private static final Pattern ENV_REF = Pattern.compile("\\$\\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?}");

    private final ObjectMapper yaml = new ObjectMapper(new YAMLFactory())
            // Fail on typos like "endpoint:" instead of silently ignoring them.
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    private final Function<String, String> env;

    public ConfigLoader() {
        this(System::getenv);
    }

    public ConfigLoader(Function<String, String> env) {
        this.env = env;
    }

    public ScanConfig load(Path file) throws IOException {
        return parse(Files.readString(file), file.toString());
    }

    public ScanConfig parse(String text, String source) {
        String interpolated = interpolate(text, source);
        if (interpolated.isBlank()) {
            return ScanConfig.empty();
        }
        try {
            ScanConfig config = yaml.readValue(interpolated, ScanConfig.class);
            return config == null ? ScanConfig.empty() : config;
        } catch (UnrecognizedPropertyException e) {
            throw new IllegalArgumentException(source + ": unknown setting '" + e.getPropertyName() + "'");
        } catch (JsonProcessingException e) {
            String hint = e.getOriginalMessage().contains("flow")
                    ? " (in YAML, {braces} inside [a, b] lists start a map: quote paths like \"GET /x/{id}\" or use a '- item' list)"
                    : "";
            throw new IllegalArgumentException(source + ": " + e.getOriginalMessage().replace('\n', ' ') + hint, e);
        }
    }

    String interpolate(String text, String source) {
        List<String> missing = new ArrayList<>();
        StringBuilder out = new StringBuilder();
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (i > 0) {
                out.append('\n');
            }
            if (line.stripLeading().startsWith("#")) {
                out.append(line); // a commented-out ${VAR} shouldn't be required
                continue;
            }
            Matcher m = ENV_REF.matcher(line);
            while (m.find()) {
                String value = env.apply(m.group(1));
                if (value == null) {
                    value = m.group(2);
                }
                if (value == null) {
                    missing.add(m.group(1));
                    value = "";
                }
                m.appendReplacement(out, Matcher.quoteReplacement(value));
            }
            m.appendTail(out);
        }
        if (!missing.isEmpty()) {
            throw new IllegalArgumentException(source + ": environment variable(s) not set: " + String.join(", ", missing));
        }
        return out.toString();
    }
}
