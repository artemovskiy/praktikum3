package network;

import java.io.IOException;
import java.util.List;
import java.util.Set;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@SpringBootApplication
@RestController
public class AssessmentApplication {
    public static void main(String[] args) {
        SpringApplication.run(AssessmentApplication.class, args);
    }

    record Event(String nodeId, String nodeRole, String criticality, String srcIp, String protocol,
                 Integer port, String rate, Integer failedLogins, String payloadSig, String policyService, String policyValue) {}
    record Report(Integer score, String grade, String verdict, List<String> threats, String recommendation, Event event) {}

    private final ClipsEngine clips;

    AssessmentApplication(ClipsEngine clips) {
        this.clips = clips;
    }

    private static boolean oneOf(String value, String... options) {
        return value != null && Set.of(options).contains(value);
    }

    @PostMapping("/api/assessment")
    Report assess(@RequestBody Event e) throws IOException, InterruptedException {
        if (e.nodeId == null || e.nodeId.isBlank() || e.nodeId.length() > 100 ||
            e.srcIp == null || !e.srcIp.matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}") ||
            java.util.Arrays.stream(e.srcIp.split("\\.")).mapToInt(Integer::parseInt).anyMatch(n -> n > 255) ||
            e.port == null || e.port < 1 || e.port > 65535 || e.failedLogins == null || e.failedLogins < 0 ||
            !oneOf(e.protocol,"tcp","udp") || !oneOf(e.nodeRole,"web","db","dns","proxy") ||
            !oneOf(e.criticality,"high","medium","low") || !oneOf(e.rate,"high","medium","low") ||
            !oneOf(e.policyService,"ssh","dns","http") || !oneOf(e.policyValue,"allow","deny") ||
            !oneOf(e.payloadSig,"SYN","GET /","UNION SELECT","TUNNELDATA","ssh"))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Некорректные параметры события");

        return clips.assess(e);
    }
}
