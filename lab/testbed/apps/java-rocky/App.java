// PYRE testbed app: a plain JDK HTTP server on Rocky Linux. Lab-only; deliberately simple.
//
// The /vuln/* endpoints are the testbed's mock vulnerability API (the same in every testbed
// app). They exist only in the `vulnerable` variant; `patched` answers 403. They are
// deliberately unsafe and must never be reachable outside the lab network.
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public class App {
    private static final String VARIANT =
            System.getenv().getOrDefault("PYRE_VARIANT", "vulnerable");
    private static final Map<String, List<String>> COMMANDS =
            Map.of("id", List.of("id"), "uname", List.of("uname", "-a")); // fixed, harmless

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", 8080), 0);
        server.createContext("/health", ex -> send(ex, 200, "text/plain", "ok\n"));
        server.createContext("/vuln/", App::vuln);
        server.createContext("/", ex -> {
            if (!ex.getRequestURI().getPath().equals("/")) {
                send(ex, 404, "text/plain", "not found\n");
                return;
            }
            send(ex, 200, "application/json",
                    "{\"app\":\"java-rocky\",\"variant\":\"" + VARIANT + "\"}");
        });
        server.start();
    }

    private static void vuln(HttpExchange ex) throws IOException {
        if (!VARIANT.equals("vulnerable")) {
            send(ex, 403, "text/plain", "forbidden\n");
            return;
        }
        Map<String, String> q = query(ex);
        try {
            switch (ex.getRequestURI().getPath()) {
                case "/vuln/read" -> sendBytes(ex, 200, Files.readAllBytes(Path.of(q.get("path"))));
                case "/vuln/exec" -> {
                    List<String> argv = COMMANDS.get(q.getOrDefault("cmd", "id"));
                    if (argv == null) {
                        send(ex, 400, "text/plain", "unknown command\n");
                        return;
                    }
                    Process p = new ProcessBuilder(argv).redirectErrorStream(true).start();
                    byte[] out = p.getInputStream().readAllBytes();
                    p.waitFor(10, TimeUnit.SECONDS);
                    sendBytes(ex, 200, out);
                }
                case "/vuln/write" -> {
                    Files.writeString(Path.of(q.get("path")), q.getOrDefault("content", ""));
                    send(ex, 200, "text/plain", "written\n");
                }
                case "/vuln/connect" -> {
                    try (Socket s = new Socket()) {
                        s.connect(new InetSocketAddress(q.get("host"),
                                Integer.parseInt(q.get("port"))), 3000);
                        String data = q.getOrDefault("data", "");
                        if (!data.isEmpty()) {
                            s.getOutputStream().write((data + "\n").getBytes(StandardCharsets.UTF_8));
                        }
                    }
                    send(ex, 200, "text/plain", "connected\n");
                }
                case "/vuln/dns" -> {
                    String name = q.get("name");
                    String addr = InetAddress.getByName(name).getHostAddress();
                    send(ex, 200, "application/json",
                            "{\"name\":\"" + name + "\",\"addr\":\"" + addr + "\"}");
                }
                case "/vuln/crash" -> {
                    send(ex, 200, "text/plain", "crashing\n");
                    new Thread(() -> {
                        try { Thread.sleep(100); } catch (InterruptedException ignored) { }
                        Runtime.getRuntime().halt(1); // java is PID 1: the container exits
                    }).start();
                }
                default -> send(ex, 404, "text/plain", "not found\n");
            }
        } catch (IOException | RuntimeException | InterruptedException e) {
            send(ex, 502, "text/plain", "failed: " + e + "\n");
        }
    }

    private static Map<String, String> query(HttpExchange ex) {
        Map<String, String> out = new HashMap<>();
        String raw = ex.getRequestURI().getRawQuery();
        if (raw == null) {
            return out;
        }
        for (String pair : raw.split("&")) {
            int i = pair.indexOf('=');
            String k = i < 0 ? pair : pair.substring(0, i);
            String v = i < 0 ? "" : pair.substring(i + 1);
            out.put(URLDecoder.decode(k, StandardCharsets.UTF_8),
                    URLDecoder.decode(v, StandardCharsets.UTF_8));
        }
        return out;
    }

    private static void send(HttpExchange ex, int status, String type, String body)
            throws IOException {
        ex.getResponseHeaders().set("Content-Type", type);
        sendBytes(ex, status, body.getBytes(StandardCharsets.UTF_8));
    }

    private static void sendBytes(HttpExchange ex, int status, byte[] bytes) throws IOException {
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
