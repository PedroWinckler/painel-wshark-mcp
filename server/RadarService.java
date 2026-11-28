import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class RadarService {

    public static final int[] DEFAULT_PORTS = new int[]{21, 22, 23, 53, 80, 135, 139, 443, 445, 3389, 8080};

    public static class HostInterface {
        public String name;
        public String displayName;
        public String ipv4;
        public int prefixLength;
        public String subnet;
        public String mac;
        public boolean loopback;
    }

    public static class LanHost {
        public String ip;
        public String mac;
        public String role;
        public String arpType;
        public boolean randomizedMac;
        public boolean localHost;
        public String discovery;
        public List<Integer> openPorts = new ArrayList<>();
    }

    public static class PortProbeResult {
        public int port;
        public String service;
        public boolean open;
        public long latencyMs;
    }

    public static List<HostInterface> listSystemInterfaces() {
        List<HostInterface> list = new ArrayList<>();
        try {
            var nets = NetworkInterface.getNetworkInterfaces();
            while (nets != null && nets.hasMoreElements()) {
                NetworkInterface ni = nets.nextElement();
                if (!ni.isUp()) continue;
                byte[] hw = ni.getHardwareAddress();
                String macStr = hw != null && hw.length == 6 ? formatMac(hw) : "";
                for (InterfaceAddress ia : ni.getInterfaceAddresses()) {
                    InetAddress addr = ia.getAddress();
                    if (addr instanceof Inet4Address) {
                        HostInterface hi = new HostInterface();
                        hi.name = ni.getName();
                        hi.displayName = ni.getDisplayName();
                        hi.ipv4 = addr.getHostAddress();
                        hi.prefixLength = ia.getNetworkPrefixLength();
                        hi.subnet = computeSubnetCidr(hi.ipv4, hi.prefixLength);
                        hi.mac = macStr;
                        hi.loopback = ni.isLoopback();
                        list.add(hi);
                    }
                }
            }
        } catch (Exception ignored) {}
        return list;
    }

    public static HostInterface primaryInterface(List<HostInterface> ifaces) {
        for (HostInterface hi : ifaces) {
            if (!hi.loopback && isPrivateIpv4(hi.ipv4)) return hi;
        }
        for (HostInterface hi : ifaces) {
            if (!hi.loopback) return hi;
        }
        return ifaces.isEmpty() ? null : ifaces.get(0);
    }

    public static List<LanHost> scanLan(boolean probePorts) {
        List<HostInterface> ifaces = listSystemInterfaces();
        HostInterface primary = primaryInterface(ifaces);
        List<LanHost> hosts = new ArrayList<>();
        Set<String> seen = new HashSet<>();

        if (primary != null) {
            LanHost self = new LanHost();
            self.ip = primary.ipv4;
            self.mac = primary.mac.isEmpty() ? "02:00:00:00:00:01" : primary.mac;
            self.role = "Estacao Local";
            self.arpType = "local";
            self.randomizedMac = isLocallyAdministeredMac(self.mac);
            self.localHost = true;
            self.discovery = "Interface ativa do SO";
            hosts.add(self);
            seen.add(self.ip);
        }

        Pattern linePattern = Pattern.compile("(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})\\s+(\\S+)");
        try {
            Process proc = new ProcessBuilder("arp", "-a").redirectErrorStream(true).start();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    Matcher m = linePattern.matcher(line);
                    if (!m.find()) continue;
                    String ip = m.group(1);
                    String mac = m.group(2).replace('-', ':').toLowerCase(Locale.ROOT);
                    String arpType = m.group(3);
                    if (!isPrivateIpv4(ip) || "ff:ff:ff:ff:ff:ff".equals(mac) || seen.contains(ip)) continue;
                    seen.add(ip);

                    LanHost h = new LanHost();
                    h.ip = ip;
                    h.mac = mac;
                    h.arpType = arpType;
                    h.randomizedMac = isLocallyAdministeredMac(mac);
                    h.localHost = false;
                    h.role = classifyRole(ip, h.randomizedMac);
                    h.discovery = "Tabela ARP local (L2)";
                    hosts.add(h);
                }
            }
            proc.waitFor();
        } catch (Exception ignored) {}

        if (probePorts && !hosts.isEmpty()) {
            ExecutorService pool = Executors.newFixedThreadPool(16);
            try {
                int maxHosts = Math.min(hosts.size(), 16);
                for (int i = 0; i < maxHosts; i++) {
                    LanHost host = hosts.get(i);
                    List<Callable<Integer>> tasks = new ArrayList<>();
                    for (int port : DEFAULT_PORTS) {
                        tasks.add(() -> isTcpPortOpen(host.ip, port, 180) ? port : -1);
                    }
                    List<Future<Integer>> results = pool.invokeAll(tasks);
                    for (Future<Integer> f : results) {
                        int openPort = f.get();
                        if (openPort > 0) host.openPorts.add(openPort);
                    }
                    Collections.sort(host.openPorts);
                    if (!host.openPorts.isEmpty()) {
                        host.discovery = "Radar Ativo LAN (ARP + TCP)";
                    }
                }
            } catch (Exception ignored) {
            } finally {
                pool.shutdownNow();
            }
        }

        return hosts;
    }

    public static List<PortProbeResult> verifyHostPorts(String ip, int[] ports) {
        List<PortProbeResult> out = new ArrayList<>();
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(12, Math.max(1, ports.length)));
        try {
            List<Callable<PortProbeResult>> tasks = new ArrayList<>();
            for (int port : ports) {
                tasks.add(() -> {
                    long t0 = System.nanoTime();
                    boolean open = isTcpPortOpen(ip, port, 350);
                    long ms = Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
                    PortProbeResult r = new PortProbeResult();
                    r.port = port;
                    r.service = serviceName(port);
                    r.open = open;
                    r.latencyMs = ms;
                    return r;
                });
            }
            for (Future<PortProbeResult> fut : pool.invokeAll(tasks)) {
                out.add(fut.get());
            }
        } catch (Exception ignored) {
        } finally {
            pool.shutdownNow();
        }
        return out;
    }

    public static Path writeRadarPcap(List<LanHost> hosts, String localIp, Path outputFile) throws IOException {
        Files.createDirectories(outputFile.getParent());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeIntLE(out, 0xa1b2c3d4);
        writeShortLE(out, 2);
        writeShortLE(out, 4);
        writeIntLE(out, 0);
        writeIntLE(out, 0);
        writeIntLE(out, 65535);
        writeIntLE(out, 1);

        byte[] myIp = parseIpv4OrDefault(localIp, new byte[]{(byte) 192, (byte) 168, 1, 10});
        byte[] myMac = new byte[]{0x02, 0x00, 0x00, 0x30, 0x00, 0x01};
        byte[] broadcastMac = new byte[]{(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff};
        long baseTime = System.currentTimeMillis();
        int step = 0;
        int ipId = 1;

        for (LanHost host : hosts) {
            byte[] targetIp = parseIpv4OrDefault(host.ip, null);
            if (targetIp == null) continue;
            byte[] targetMac = parseMacOrDefault(host.mac, new byte[]{0x02, 0x00, 0x00, 0x30, 0x00, (byte) (10 + step)});
            long t = baseTime + step * 150L;

            writePcapPacket(out, t, buildEthArpFrame(myMac, broadcastMac, 1, myMac, myIp, new byte[6], targetIp));
            writePcapPacket(out, t + 12, buildEthArpFrame(targetMac, myMac, 2, targetMac, targetIp, myMac, myIp));

            int pIdx = 0;
            for (int port : host.openPorts) {
                int srcPort = 52000 + step * 20 + pIdx;
                writePcapPacket(out, t + 30 + pIdx * 15L,
                        buildEthIpv4TcpFrame(myMac, targetMac, myIp, targetIp, srcPort, port, 1000 + pIdx * 10, 0, 0x02, new byte[0], ipId++));
                writePcapPacket(out, t + 36 + pIdx * 15L,
                        buildEthIpv4TcpFrame(targetMac, myMac, targetIp, myIp, port, srcPort, 5000 + pIdx * 10, 1001 + pIdx * 10, 0x12, new byte[0], ipId++));
                pIdx++;
            }
            step++;
        }

        Files.write(outputFile, out.toByteArray());
        return outputFile;
    }

    public static boolean isPrivateIpv4(String ip) {
        if (ip == null) return false;
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) return false;
        try {
            int a = Integer.parseInt(parts[0]);
            int b = Integer.parseInt(parts[1]);
            int c = Integer.parseInt(parts[2]);
            int d = Integer.parseInt(parts[3]);
            if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return false;
            if (d == 255 || d == 0) return false;
            return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168);
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public static boolean isLocallyAdministeredMac(String mac) {
        if (mac == null || mac.length() < 2) return false;
        try {
            int firstByte = Integer.parseInt(mac.substring(0, 2), 16);
            return (firstByte & 0x02) != 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public static String classifyRole(String ip, boolean randomizedMac) {
        if (ip != null && (ip.endsWith(".1") || ip.endsWith(".254"))) return "Gateway / Roteador";
        if (randomizedMac) return "Dispositivo Movel (MAC Privado)";
        return "Estacao / Host LAN";
    }

    public static String serviceName(int port) {
        Map<Integer, String> names = new LinkedHashMap<>();
        names.put(21, "FTP");
        names.put(22, "SSH");
        names.put(23, "Telnet");
        names.put(53, "DNS");
        names.put(80, "HTTP");
        names.put(135, "MSRPC");
        names.put(139, "NetBIOS");
        names.put(443, "HTTPS");
        names.put(445, "SMB");
        names.put(3389, "RDP");
        names.put(5432, "PostgreSQL");
        names.put(8080, "HTTP-Alt");
        return names.getOrDefault(port, "TCP-" + port);
    }

    public static int[] parsePortsCsv(String csv) {
        if (csv == null || csv.isBlank()) return DEFAULT_PORTS;
        List<Integer> list = new ArrayList<>();
        for (String token : csv.split("[,\\s]+")) {
            try {
                int p = Integer.parseInt(token.trim());
                if (p >= 1 && p <= 65535 && !list.contains(p)) list.add(p);
            } catch (NumberFormatException ignored) {}
            if (list.size() >= 25) break;
        }
        return list.isEmpty() ? DEFAULT_PORTS : list.stream().mapToInt(Integer::intValue).toArray();
    }

    private static boolean isTcpPortOpen(String ip, int port, int timeoutMs) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(ip, port), timeoutMs);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static String computeSubnetCidr(String ip, int prefix) {
        if (ip == null || prefix <= 0 || prefix > 32) return "";
        String[] p = ip.split("\\.");
        if (p.length != 4) return "";
        try {
            int addr = (Integer.parseInt(p[0]) << 24)
                    | (Integer.parseInt(p[1]) << 16)
                    | (Integer.parseInt(p[2]) << 8)
                    | Integer.parseInt(p[3]);
            int mask = prefix == 0 ? 0 : (0xffffffff << (32 - prefix));
            int net = addr & mask;
            return ((net >>> 24) & 0xff) + "." + ((net >>> 16) & 0xff) + "."
                    + ((net >>> 8) & 0xff) + "." + (net & 0xff) + "/" + prefix;
        } catch (Exception e) {
            return "";
        }
    }

    public static String hostsToJson(List<LanHost> hosts) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < hosts.size(); i++) {
            if (i > 0) sb.append(",");
            LanHost h = hosts.get(i);
            sb.append("{");
            sb.append("\"ip\":\"").append(PcapAnalyzer.esc(h.ip)).append("\",");
            sb.append("\"mac\":\"").append(PcapAnalyzer.esc(h.mac)).append("\",");
            sb.append("\"role\":\"").append(PcapAnalyzer.esc(h.role)).append("\",");
            sb.append("\"arpType\":\"").append(PcapAnalyzer.esc(h.arpType)).append("\",");
            sb.append("\"randomizedMac\":").append(h.randomizedMac).append(",");
            sb.append("\"localHost\":").append(h.localHost).append(",");
            sb.append("\"discovery\":\"").append(PcapAnalyzer.esc(h.discovery)).append("\",");
            sb.append("\"openPorts\":[");
            for (int j = 0; j < h.openPorts.size(); j++) {
                if (j > 0) sb.append(",");
                sb.append(h.openPorts.get(j));
            }
            sb.append("]}");
        }
        sb.append("]");
        return sb.toString();
    }

    public static String interfacesToJson(List<HostInterface> list) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(",");
            HostInterface hi = list.get(i);
            sb.append("{");
            sb.append("\"name\":\"").append(PcapAnalyzer.esc(hi.name)).append("\",");
            sb.append("\"displayName\":\"").append(PcapAnalyzer.esc(hi.displayName)).append("\",");
            sb.append("\"ipv4\":\"").append(PcapAnalyzer.esc(hi.ipv4)).append("\",");
            sb.append("\"subnet\":\"").append(PcapAnalyzer.esc(hi.subnet)).append("\",");
            sb.append("\"mac\":\"").append(PcapAnalyzer.esc(hi.mac)).append("\",");
            sb.append("\"loopback\":").append(hi.loopback);
            sb.append("}");
        }
        sb.append("]");
        return sb.toString();
    }

    public static String probesToJson(List<PortProbeResult> list) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(",");
            PortProbeResult r = list.get(i);
            sb.append("{");
            sb.append("\"port\":").append(r.port).append(",");
            sb.append("\"service\":\"").append(PcapAnalyzer.esc(r.service)).append("\",");
            sb.append("\"open\":").append(r.open).append(",");
            sb.append("\"latencyMs\":").append(r.latencyMs);
            sb.append("}");
        }
        sb.append("]");
        return sb.toString();
    }

    private static byte[] buildEthArpFrame(byte[] ethSrc, byte[] ethDst, int opcode,
                                           byte[] senderMac, byte[] senderIp, byte[] targetMac, byte[] targetIp) throws IOException {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.write(ethDst);
        frame.write(ethSrc);
        frame.write(0x08);
        frame.write(0x06);
        DataOutputStream dos = new DataOutputStream(frame);
        dos.writeShort(1);
        dos.writeShort(0x0800);
        dos.writeByte(6);
        dos.writeByte(4);
        dos.writeShort(opcode);
        dos.write(senderMac);
        dos.write(senderIp);
        dos.write(targetMac);
        dos.write(targetIp);
        dos.flush();
        return frame.toByteArray();
    }

    private static byte[] buildEthIpv4TcpFrame(byte[] ethSrc, byte[] ethDst, byte[] srcIp, byte[] dstIp,
                                               int srcPort, int dstPort, int seq, int ack, int flags,
                                               byte[] payload, int ipId) throws IOException {
        int totalLen = 40 + payload.length;
        byte[] ip = new byte[20];
        ip[0] = 0x45;
        ip[2] = (byte) ((totalLen >> 8) & 0xff);
        ip[3] = (byte) (totalLen & 0xff);
        ip[4] = (byte) ((ipId >> 8) & 0xff);
        ip[5] = (byte) (ipId & 0xff);
        ip[6] = 0x40;
        ip[8] = 64;
        ip[9] = 6;
        System.arraycopy(srcIp, 0, ip, 12, 4);
        System.arraycopy(dstIp, 0, ip, 16, 4);
        int ipCsum = checksum16(ip, 0, ip.length);
        ip[10] = (byte) ((ipCsum >> 8) & 0xff);
        ip[11] = (byte) (ipCsum & 0xff);

        byte[] tcp = new byte[20 + payload.length];
        tcp[0] = (byte) ((srcPort >> 8) & 0xff);
        tcp[1] = (byte) (srcPort & 0xff);
        tcp[2] = (byte) ((dstPort >> 8) & 0xff);
        tcp[3] = (byte) (dstPort & 0xff);
        writeIntBE(tcp, 4, seq);
        writeIntBE(tcp, 8, ack);
        tcp[12] = 0x50;
        tcp[13] = (byte) (flags & 0xff);
        tcp[14] = (byte) 0xfa;
        tcp[15] = (byte) 0xf0;
        System.arraycopy(payload, 0, tcp, 20, payload.length);

        ByteArrayOutputStream pseudo = new ByteArrayOutputStream();
        pseudo.write(srcIp);
        pseudo.write(dstIp);
        pseudo.write(0);
        pseudo.write(6);
        pseudo.write((tcp.length >> 8) & 0xff);
        pseudo.write(tcp.length & 0xff);
        pseudo.write(tcp);
        byte[] pb = pseudo.toByteArray();
        int tcpCsum = checksum16(pb, 0, pb.length);
        tcp[16] = (byte) ((tcpCsum >> 8) & 0xff);
        tcp[17] = (byte) (tcpCsum & 0xff);

        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.write(ethDst);
        frame.write(ethSrc);
        frame.write(0x08);
        frame.write(0x00);
        frame.write(ip);
        frame.write(tcp);
        return frame.toByteArray();
    }

    private static int checksum16(byte[] buf, int offset, int length) {
        long sum = 0;
        int i = offset;
        int end = offset + length;
        while (i + 1 < end) {
            sum += ((buf[i] & 0xff) << 8) | (buf[i + 1] & 0xff);
            i += 2;
        }
        if (i < end) sum += (buf[i] & 0xff) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (~((int) sum)) & 0xffff;
    }

    private static void writePcapPacket(ByteArrayOutputStream out, long timestampMs, byte[] frame) throws IOException {
        writeIntLE(out, (int) (timestampMs / 1000L));
        writeIntLE(out, (int) ((timestampMs % 1000L) * 1000L));
        writeIntLE(out, frame.length);
        writeIntLE(out, frame.length);
        out.write(frame);
    }

    private static void writeIntLE(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff);
        out.write((v >> 8) & 0xff);
        out.write((v >> 16) & 0xff);
        out.write((v >> 24) & 0xff);
    }

    private static void writeShortLE(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff);
        out.write((v >> 8) & 0xff);
    }

    private static void writeIntBE(byte[] buf, int offset, int v) {
        buf[offset] = (byte) ((v >> 24) & 0xff);
        buf[offset + 1] = (byte) ((v >> 16) & 0xff);
        buf[offset + 2] = (byte) ((v >> 8) & 0xff);
        buf[offset + 3] = (byte) (v & 0xff);
    }

    private static String formatMac(byte[] b) {
        return String.format("%02x:%02x:%02x:%02x:%02x:%02x",
                b[0] & 0xff, b[1] & 0xff, b[2] & 0xff, b[3] & 0xff, b[4] & 0xff, b[5] & 0xff);
    }

    private static byte[] parseIpv4OrDefault(String ip, byte[] fallback) {
        if (ip == null) return fallback;
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) return fallback;
        byte[] out = new byte[4];
        try {
            for (int i = 0; i < 4; i++) {
                int v = Integer.parseInt(parts[i]);
                if (v < 0 || v > 255) return fallback;
                out[i] = (byte) v;
            }
            return out;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static byte[] parseMacOrDefault(String mac, byte[] fallback) {
        if (mac == null) return fallback;
        String[] parts = mac.trim().replace('-', ':').split(":");
        if (parts.length != 6) return fallback;
        byte[] out = new byte[6];
        try {
            for (int i = 0; i < 6; i++) out[i] = (byte) Integer.parseInt(parts[i], 16);
            return out;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
