package network;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

@Service
class ClipsEngine {
    private final ObjectMapper json;
    private final String python;
    private Path directory;
    private static final String SCRIPT = "assessment.py";
    private static final String RULES = "network_security_assessment.clp";

    ClipsEngine(ObjectMapper json, @Value("${clips.python:python}") String python) {
        this.json = json;
        this.python = python;
    }

    @PostConstruct
    void start() throws Exception {
        directory = Files.createTempDirectory("network-clips-");
        try {
            for (String name : new String[]{SCRIPT, RULES}) {
                try (var source = new ClassPathResource(name).getInputStream()) {
                    Files.copy(source, directory.resolve(name));
                }
            }
            var count = json.readTree(run(null)).path("rules").asInt();
            if (count < 1) throw new IOException("База CLIPS пуста");
            LoggerFactory.getLogger(getClass()).info("CLIPS loaded {} rules from {}", count, RULES);
        } catch (Exception failure) {
            close();
            throw failure;
        }
    }

    AssessmentApplication.Report assess(AssessmentApplication.Event event) throws IOException, InterruptedException {
        return json.readValue(run(event), AssessmentApplication.Report.class);
    }

    private byte[] run(AssessmentApplication.Event event) throws IOException, InterruptedException {
        Path output = Files.createTempFile(directory, "result-", ".json");
        try {
            var builder = new ProcessBuilder(python, directory.resolve(SCRIPT).toString(),
                    directory.resolve(RULES).toString(), output.toString());
            builder.environment().put("PYTHONIOENCODING", "utf-8");
            var process = builder.redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.INHERIT).start();
            try {
                try (var input = process.getOutputStream()) {
                    json.writeValue(input, event);
                }
                if (!process.waitFor(15, TimeUnit.SECONDS)) throw new IOException("CLIPS timeout");
                if (process.exitValue() != 0) throw new IOException("CLIPS failed. Check CLIPS_PYTHON and clipspy.");
                return Files.readAllBytes(output);
            } finally {
                if (process.isAlive()) process.destroyForcibly().waitFor();
            }
        } finally {
            Files.deleteIfExists(output);
        }
    }

    @PreDestroy
    void close() throws IOException {
        Files.deleteIfExists(directory.resolve(SCRIPT));
        Files.deleteIfExists(directory.resolve(RULES));
        Files.deleteIfExists(directory);
    }
}