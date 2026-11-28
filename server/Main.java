import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.stream.Stream;

public class Main {

    private static final int MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
    private static final DateTimeFormatter FILE_TS = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneId.systemDefault());

    private static Path baseDir;
    private static Path publicDir;
    private static Path capturesDir;
    private static McpClient mcp;

    public static void main(String[] args) throws IOException {
        int port = parsePort(System.getenv("PORT"), 4173);
        String host = System.getenv("HOST");
        if (host == null || host.isBlank()) host = "127.0.0.1";

        baseDir = resolveProjectRoot();
        publicDir = baseDir.resolve("public").toAbsolutePath().normalize();
        capturesDir = baseDir.resolve("data").resolve("captures").toAbsolutePath().normalize();
        Files.createDirectories(capturesDir);
        mcp = new McpClient(capturesDir);

        HttpServer http = HttpServer.create(new InetSocketAddress(host, port), 0);

        http.createContext("/", Main::handleStatic);
        http.createContext("/api/health", Main::handleHealth);
        http.createContext("/api/interfaces", Main::handleInterfaces);
        http.createContext("/api/radar/scan", Main::handleRadarScan);
        http.createContext("/api/radar/verify-host", Main::handleVerifyHost);
        http.createContext("/api/captures", Main::handleCaptures);
        http.createContext("/api/captures/upload", Main::handleUpload);
        http.createContext("/api/captures/analyze", Main::handleAnalyzeExisting);
        http.createContext("/api/captures/download", Main::handleDownload);
        http.createContext("/api/live-capture", Main::handleLiveCapture);

        http.setExecutor(Executors.newCachedThreadPool());
        http.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> mcp.close()));

        System.out.println("============================================================");
        System.out.println("  PAINEL_WSHARK MCP - Blue Team & Radar LAN");
        System.out.println("  Disponivel em: http://" + host + ":" + port);
        System.out.println("  Capturas confinadas em: " + capturesDir);
        System.out.println("============================================================");
    }

    private static void handleStatic(HttpExchange exchange) throws IOException {
        String reqPath = exchange.getRequestURI().getPath();
        if ("/".equals(reqPath)) reqPath = "/index.html";
        Path file = publicDir.resolve(reqPath.substring(1)).normalize();
        if (!file.startsWith(publicDir) || !Files.isRegularFile(file)) {
            sendText(exchange, 404, "text/plain; charset=utf-8", "Nao encontrado");
            return;
        }
        String ct = contentTypeFor(file.getFileName().toString());
        byte[] bytes = Files.readAllBytes(file);
        exchange.getResponseHeaders().set("Content-Type", ct);
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void handleHealth(HttpExchange exchange) throws IOException {
        boolean connected = mcp.tryConnect();
        boolean canCapture = connected && mcp.hasTool("wireshark_capture");
        List<RadarService.HostInterface> ifaces = RadarService.listSystemInterfaces();
        RadarService.HostInterface primary = RadarService.primaryInterface(ifaces);

        String mode = connected ? "wireshark-mcp" : "radar-pcap-local";
        String detail = connected
                ? "Wireshark MCP conectado (perfil full, " + mcp.getToolCount() + " ferramentas)."
                : "Wireshark MCP ausente no PATH; Radar LAN e analisador PCAP nativo operacionais.";

        StringBuilder sb = new StringBuilder("{");
        sb.append("\"ok\":true,");
        sb.append("\"mode\":\"").append(mode).append("\",");
        sb.append("\"mcpConnected\":").append(connected).append(",");
        sb.append("\"toolCount\":").append(mcp.getToolCount()).append(",");
        sb.append("\"tsharkDetected\":").append(mcp.isTsharkDetected()).append(",");
        sb.append("\"canCapture\":").append(canCapture).append(",");
        sb.append("\"detail\":\"").append(PcapAnalyzer.esc(detail)).append("\",");
        if (primary != null) {
            sb.append("\"primaryInterface\":{");
            sb.append("\"name\":\"").append(PcapAnalyzer.esc(primary.displayName)).append("\",");
            sb.append("\"ipv4\":\"").append(PcapAnalyzer.esc(primary.ipv4)).append("\",");
            sb.append("\"subnet\":\"").append(PcapAnalyzer.esc(primary.subnet)).append("\",");
            sb.append("\"mac\":\"").append(PcapAnalyzer.esc(primary.mac)).append("\"}");
        } else {
            sb.append("\"primaryInterface\":null");
        }
        sb.append("}");
        sendJson(exchange, 200, sb.toString());
    }

    private static void handleInterfaces(HttpExchange exchange) throws IOException {
        List<RadarService.HostInterface> ifaces = RadarService.listSystemInterfaces();
        String json = "{\"ok\":true,\"interfaces\":" + RadarService.interfacesToJson(ifaces) + "}";
        sendJson(exchange, 200, json);
    }

    private static void handleRadarScan(HttpExchange exchange) throws IOException {
        String consent = queryParam(exchange, "consent");
        if (!"true".equalsIgnoreCase(consent)) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"Consentimento obrigatorio: confirme autorizacao para varrer esta rede local.\"}");
            return;
        }
        boolean probePorts = "true".equalsIgnoreCase(queryParam(exchange, "probePorts"));
        boolean savePcap = !"false".equalsIgnoreCase(queryParam(exchange, "savePcap"));

        List<RadarService.LanHost> hosts = RadarService.scanLan(probePorts);
        List<RadarService.HostInterface> ifaces = RadarService.listSystemInterfaces();
        RadarService.HostInterface primary = RadarService.primaryInterface(ifaces);
        String myIp = primary != null ? primary.ipv4 : "192.168.1.10";

        String analysisJson = null;
        if (savePcap && !hosts.isEmpty()) {
            String fileName = "radar-lan-" + FILE_TS.format(Instant.now()) + ".pcap";
            Path outFile = capturesDir.resolve(fileName);
            RadarService.writeRadarPcap(hosts, myIp, outFile);
            if (mcp.isConnected()) {
                mcp.runSecurityDetectors(outFile);
            }
            String source = mcp.isConnected() ? "Radar LAN + Wireshark MCP" : "Radar LAN (libpcap v2.4)";
            analysisJson = PcapAnalyzer.analyzePcapToJson(outFile, source);
        }

        StringBuilder sb = new StringBuilder("{");
        sb.append("\"ok\":true,");
        sb.append("\"scannedAt\":\"").append(Instant.now()).append("\",");
        sb.append("\"probePorts\":").append(probePorts).append(",");
        sb.append("\"hosts\":").append(RadarService.hostsToJson(hosts));
        if (analysisJson != null) {
            sb.append(",\"analysis\":").append(analysisJson);
        }
        sb.append("}");
        sendJson(exchange, 200, sb.toString());
    }

    private static void handleVerifyHost(HttpExchange exchange) throws IOException {
        String consent = queryParam(exchange, "consent");
        if (!"true".equalsIgnoreCase(consent)) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"Consentimento obrigatorio antes de sondar um host.\"}");
            return;
        }
        String ip = queryParam(exchange, "ip");
        if (ip == null || (!RadarService.isPrivateIpv4(ip) && !"127.0.0.1".equals(ip.trim()))) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"Informe um IPv4 privado valido (RFC 1918) ou 127.0.0.1.\"}");
            return;
        }
        int[] ports = RadarService.parsePortsCsv(queryParam(exchange, "ports"));
        List<RadarService.PortProbeResult> results = RadarService.verifyHostPorts(ip.trim(), ports);
        String json = "{\"ok\":true,\"ip\":\"" + PcapAnalyzer.esc(ip.trim()) + "\",\"results\":" + RadarService.probesToJson(results) + "}";
        sendJson(exchange, 200, json);
    }

    private static void handleCaptures(HttpExchange exchange) throws IOException {
        List<Path> files = new ArrayList<>();
        try (Stream<Path> stream = Files.list(capturesDir)) {
            stream.filter(Files::isRegularFile)
                  .filter(p -> p.getFileName().toString().toLowerCase(Locale.ROOT).matches(".*\\.(pcap|pcapng|cap)$"))
                  .sorted(Comparator.comparingLong(Main::lastModifiedSafe).reversed())
                  .forEach(files::add);
        }
        StringBuilder sb = new StringBuilder("{\"ok\":true,\"captures\":[");
        for (int i = 0; i < files.size(); i++) {
            if (i > 0) sb.append(",");
            Path f = files.get(i);
            sb.append("{\"name\":\"").append(PcapAnalyzer.esc(f.getFileName().toString()))
              .append("\",\"bytes\":").append(Files.size(f))
              .append(",\"modifiedAt\":\"").append(Instant.ofEpochMilli(lastModifiedSafe(f))).append("\"}");
        }
        sb.append("]}");
        sendJson(exchange, 200, sb.toString());
    }

    private static void handleUpload(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"ok\":false,\"error\":\"Use POST para enviar capturas.\"}");
            return;
        }
        String origName = queryParam(exchange, "filename");
        if (origName == null || origName.isBlank()) origName = "upload.pcap";
        String cleanName = Paths.get(origName).getFileName().toString().replaceAll("[^a-zA-Z0-9._-]", "_");
        if (!cleanName.toLowerCase(Locale.ROOT).matches(".*\\.(pcap|pcapng|cap)$")) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"Envie um arquivo .pcap, .pcapng ou .cap valido.\"}");
            return;
        }
        byte[] body = readBoundedBody(exchange.getRequestBody(), MAX_UPLOAD_BYTES);
        if (body == null) {
            sendJson(exchange, 413, "{\"ok\":false,\"error\":\"Captura excede o limite de 50 MiB.\"}");
            return;
        }
        if (body.length < 24) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"Arquivo invalido (menos de 24 bytes).\"}");
            return;
        }

        String savedName = FILE_TS.format(Instant.now()) + "-" + cleanName;
        Path target = resolveSafeCapture(savedName);
        Files.write(target, body);

        try {
            if (mcp.isConnected()) {
                mcp.runSecurityDetectors(target);
            }
            String source = mcp.isConnected() ? "wireshark-mcp (upload)" : "Upload PCAP (Analisador local)";
            sendJson(exchange, 200, PcapAnalyzer.analyzePcapToJson(target, source));
        } catch (IOException e) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"" + PcapAnalyzer.esc(e.getMessage()) + "\"}");
        }
    }

    private static void handleAnalyzeExisting(HttpExchange exchange) throws IOException {
        Path target = resolveSafeCapture(queryParam(exchange, "file"));
        if (target == null || !Files.exists(target)) {
            sendJson(exchange, 404, "{\"ok\":false,\"error\":\"Captura nao encontrada em data/captures/.\"}");
            return;
        }
        try {
            String source = mcp.isConnected() ? "wireshark-mcp (local)" : "Captura local (data/captures)";
            sendJson(exchange, 200, PcapAnalyzer.analyzePcapToJson(target, source));
        } catch (IOException e) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"" + PcapAnalyzer.esc(e.getMessage()) + "\"}");
        }
    }

    private static void handleDownload(HttpExchange exchange) throws IOException {
        Path target = resolveSafeCapture(queryParam(exchange, "file"));
        if (target == null || !Files.exists(target)) {
            sendText(exchange, 404, "text/plain; charset=utf-8", "Captura nao encontrada.");
            return;
        }
        byte[] bytes = Files.readAllBytes(target);
        exchange.getResponseHeaders().set("Content-Type", "application/vnd.tcpdump.pcap");
        exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + target.getFileName().toString() + "\"");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void handleLiveCapture(HttpExchange exchange) throws IOException {
        if (!"true".equalsIgnoreCase(queryParam(exchange, "consent"))) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"Consentimento obrigatorio para captura ao vivo.\"}");
            return;
        }
        String iface = queryParam(exchange, "interface");
        String filter = queryParam(exchange, "filter");
        if (filter == null) filter = "";
        int duration = 15;
        try { duration = Integer.parseInt(queryParam(exchange, "duration")); } catch (Exception ignored) {}
        if (duration < 5 || duration > 300) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"A duracao deve estar entre 5 e 300 segundos.\"}");
            return;
        }
        if (filter.length() > 512) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"Filtro BPF excede 512 caracteres.\"}");
            return;
        }
        if (!mcp.tryConnect() || !mcp.hasTool("wireshark_capture")) {
            sendJson(exchange, 503, "{\"ok\":false,\"error\":\"Captura ao vivo via dumpcap requer Wireshark + wireshark-mcp instalado (pip install \\\"wireshark-mcp[index]\\\"). Use o Radar LAN ou Upload de .pcap enquanto isso.\"}");
            return;
        }
        if (iface == null || iface.isBlank()) {
            sendJson(exchange, 400, "{\"ok\":false,\"error\":\"Selecione uma interface valida.\"}");
            return;
        }
        String fileName = "live-" + FILE_TS.format(Instant.now()) + ".pcap";
        Path outFile = capturesDir.resolve(fileName);
        String resp = mcp.captureLive(iface.trim(), outFile, duration, filter.trim());
        if (resp == null || !Files.exists(outFile)) {
            sendJson(exchange, 500, "{\"ok\":false,\"error\":\"Falha ao executar wireshark_capture.\"}");
            return;
        }
        try {
            sendJson(exchange, 200, PcapAnalyzer.analyzePcapToJson(outFile, "Wireshark MCP (captura ao vivo)"));
        } catch (IOException e) {
            sendJson(exchange, 200, "{\"ok\":true,\"fileName\":\"" + PcapAnalyzer.esc(fileName) + "\",\"note\":\"" + PcapAnalyzer.esc(e.getMessage()) + "\"}");
        }
    }

    private static Path resolveSafeCapture(String fileName) {
        if (fileName == null || fileName.isBlank()) return null;
        String clean = Paths.get(fileName).getFileName().toString();
        Path resolved = capturesDir.resolve(clean).normalize();
        return resolved.startsWith(capturesDir) ? resolved : null;
    }

    private static Path resolveProjectRoot() {
        Path cwd = Paths.get("").toAbsolutePath().normalize();
        if (Files.isDirectory(cwd.resolve("public"))) return cwd;
        Path parent = cwd.getParent();
        if (parent != null && Files.isDirectory(parent.resolve("public"))) return parent;
        return cwd;
    }

    private static byte[] readBoundedBody(InputStream is, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = is.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) return null;
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static long lastModifiedSafe(Path p) {
        try { return Files.getLastModifiedTime(p).toMillis(); } catch (IOException e) { return 0L; }
    }

    private static int parsePort(String raw, int fallback) {
        if (raw == null || raw.isBlank()) return fallback;
        try {
            int p = Integer.parseInt(raw.trim());
            return (p >= 1024 && p <= 65535) ? p : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static String queryParam(HttpExchange exchange, String key) {
        String query = exchange.getRequestURI().getRawQuery();
        if (query == null || query.isEmpty()) return null;
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2 && kv[0].equals(key)) {
                try { return URLDecoder.decode(kv[1], "UTF-8"); } catch (Exception e) { return kv[1]; }
            }
        }
        return null;
    }

    private static String contentTypeFor(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".html")) return "text/html; charset=utf-8";
        if (lower.endsWith(".css")) return "text/css; charset=utf-8";
        if (lower.endsWith(".js")) return "application/javascript; charset=utf-8";
        if (lower.endsWith(".svg")) return "image/svg+xml";
        if (lower.endsWith(".json")) return "application/json; charset=utf-8";
        return "application/octet-stream";
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        sendText(exchange, status, "application/json; charset=utf-8", json);
    }

    private static void sendText(HttpExchange exchange, int status, String ct, String text) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", ct);
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
