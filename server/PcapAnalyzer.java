import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class PcapAnalyzer {

    public static class ParsedPacket {
        public int frameNumber;
        public double relTimeSec;
        public int length;
        public String srcIp = "";
        public String dstIp = "";
        public int srcPort = 0;
        public int dstPort = 0;
        public String protocol = "ETH";
        public String info = "";
        public String payloadPreview = "";
        public int tcpFlags = 0;
    }

    public static class Finding {
        public String id;
        public String title;
        public String category;
        public String severity;
        public String confidence;
        public String summary;
        public List<String> evidence = new ArrayList<>();
        public String displayFilter;
        public String tsharkCommand;
        public String mitreAttack;
        public String impact;
        public List<String> mitigation = new ArrayList<>();
    }

    public static String analyzePcapToJson(Path pcapFile, String sourceLabel) throws IOException {
        byte[] data = Files.readAllBytes(pcapFile);
        if (data.length < 24) {
            throw new IOException("Arquivo PCAP invalido ou vazio (menos de 24 bytes).");
        }

        ByteOrder order;
        int magicLE = ByteBuffer.wrap(data, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        int magicBE = ByteBuffer.wrap(data, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        if (magicLE == 0xa1b2c3d4 || magicLE == 0xa1b23c4d) {
            order = ByteOrder.LITTLE_ENDIAN;
        } else if (magicBE == 0xa1b2c3d4 || magicBE == 0xa1b23c4d) {
            order = ByteOrder.BIG_ENDIAN;
        } else if (magicLE == 0x0a0d0d0a) {
            throw new IOException("Arquivo .pcapng detectado. Para dissecar .pcapng diretamente, ative o Wireshark MCP (tshark) ou salve como .pcap classico.");
        } else {
            throw new IOException("Formato de arquivo nao reconhecido como libpcap valido.");
        }

        ByteBuffer bb = ByteBuffer.wrap(data).order(order);
        bb.position(20);
        int linkType = bb.getInt();

        List<ParsedPacket> packets = new ArrayList<>();
        Map<String, Integer> protocolCounts = new LinkedHashMap<>();
        Map<String, Integer> hostPacketCounts = new LinkedHashMap<>();
        Map<String, Integer> conversationCounts = new LinkedHashMap<>();
        Map<Integer, int[]> timelineBuckets = new LinkedHashMap<>();
        Map<String, Set<Integer>> synTargetsBySrc = new HashMap<>();
        Map<String, Set<String>> arpIpToMacs = new HashMap<>();

        List<Integer> httpPlainFrames = new ArrayList<>();
        List<Integer> credentialFrames = new ArrayList<>();
        List<Integer> insecurePortFrames = new ArrayList<>();
        List<Integer> dnsLongFrames = new ArrayList<>();

        long firstTsUsec = -1;
        long lastTsUsec = -1;
        long totalBytes = 0;
        int frameNo = 0;

        while (bb.remaining() >= 16 && packets.size() < 5000) {
            long tsSec = bb.getInt() & 0xffffffffL;
            long tsUsec = bb.getInt() & 0xffffffffL;
            int inclLen = bb.getInt();
            int origLen = bb.getInt();
            if (inclLen < 0 || inclLen > bb.remaining()) break;

            byte[] frame = new byte[inclLen];
            bb.get(frame);
            frameNo++;
            totalBytes += origLen;

            long absUsec = tsSec * 1_000_000L + tsUsec;
            if (firstTsUsec < 0) firstTsUsec = absUsec;
            lastTsUsec = absUsec;
            double relSec = Math.max(0.0, (absUsec - firstTsUsec) / 1_000_000.0);
            int bucketSec = (int) Math.floor(relSec);
            timelineBuckets.computeIfAbsent(bucketSec, k -> new int[2]);
            timelineBuckets.get(bucketSec)[0]++;
            timelineBuckets.get(bucketSec)[1] += origLen;

            ParsedPacket p = dissectFrame(frame, linkType, frameNo, relSec, origLen);
            packets.add(p);

            protocolCounts.merge(p.protocol, 1, Integer::sum);
            if (!p.srcIp.isEmpty()) hostPacketCounts.merge(p.srcIp, 1, Integer::sum);
            if (!p.dstIp.isEmpty()) hostPacketCounts.merge(p.dstIp, 1, Integer::sum);
            if (!p.srcIp.isEmpty() && !p.dstIp.isEmpty()) {
                conversationCounts.merge(p.srcIp + " -> " + p.dstIp, 1, Integer::sum);
            }

            if ("HTTP".equals(p.protocol)) {
                httpPlainFrames.add(p.frameNumber);
                String lower = p.payloadPreview.toLowerCase(Locale.ROOT);
                if (lower.contains("authorization: basic") || lower.contains("password=") || lower.contains("pass ")) {
                    credentialFrames.add(p.frameNumber);
                }
            }
            if ("TCP".equals(p.protocol) || "HTTP".equals(p.protocol) || "TELNET".equals(p.protocol) || "FTP".equals(p.protocol)) {
                if (p.dstPort == 21 || p.dstPort == 23 || p.dstPort == 445 || p.dstPort == 3389) {
                    insecurePortFrames.add(p.frameNumber);
                }
                if ((p.tcpFlags & 0x02) != 0 && (p.tcpFlags & 0x10) == 0 && !p.srcIp.isEmpty()) {
                    synTargetsBySrc.computeIfAbsent(p.srcIp, k -> new HashSet<>()).add(p.dstPort);
                }
            }
            if ("ARP".equals(p.protocol) && !p.srcIp.isEmpty() && !p.payloadPreview.isEmpty()) {
                arpIpToMacs.computeIfAbsent(p.srcIp, k -> new HashSet<>()).add(p.payloadPreview);
            }
            if ("DNS".equals(p.protocol) && p.length > 160) {
                dnsLongFrames.add(p.frameNumber);
            }
        }

        List<Finding> findings = new ArrayList<>();
        String fileName = pcapFile.getFileName().toString();

        if (!credentialFrames.isEmpty()) {
            Finding f = new Finding();
            f.id = "cleartext-credentials";
            f.title = "Possiveis credenciais trafegando em texto claro";
            f.category = "Credenciais em texto claro";
            f.severity = "critical";
            f.confidence = "candidate";
            f.summary = "Foram detectados padroes de autenticacao sem criptografia em pacotes da captura.";
            f.evidence.add("Frames candidatos: " + joinFrameList(credentialFrames));
            f.displayFilter = "http.authorization || ftp.request.command == \"PASS\"";
            f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"http.authorization || ftp.request.command == \\\"PASS\\\"\"";
            f.mitreAttack = "T1552.001 / T1040";
            f.impact = "Credenciais em texto claro podem ser interceptadas passivamente na rede local.";
            f.mitigation.add("Substituir protocolos sem criptografia por HTTPS, SSH ou SFTP.");
            f.mitigation.add("Rotacionar imediatamente credenciais observadas na captura.");
            findings.add(f);
        }

        if (!httpPlainFrames.isEmpty()) {
            Finding f = new Finding();
            f.id = "http-cleartext";
            f.title = "Trafego HTTP sem criptografia (texto claro) observado";
            f.category = "Protocolo inseguro";
            f.severity = "medium";
            f.confidence = "confirmed";
            f.summary = "Foram observados " + httpPlainFrames.size() + " frames HTTP trafegando sem TLS.";
            f.evidence.add("Frames HTTP: " + joinFrameList(httpPlainFrames));
            f.displayFilter = "http";
            f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"http\" -T fields -e frame.number -e ip.src -e ip.dst -e http.request.uri";
            f.mitreAttack = "T1040 (Network Sniffing)";
            f.impact = "Qualquer estacao capaz de observar o segmento pode ler cabecalhos e payloads HTTP.";
            f.mitigation.add("Habilitar HTTPS (TLS 1.2+) nos servicos web internos.");
            findings.add(f);
        }

        if (!insecurePortFrames.isEmpty()) {
            Finding f = new Finding();
            f.id = "exposed-sensitive-ports";
            f.title = "Trafego em portas sensiveis ou legadas (FTP/Telnet/SMB/RDP)";
            f.category = "Servicos expostos na LAN";
            f.severity = "high";
            f.confidence = "candidate";
            f.summary = "Foram observados pacotes envolvendo portas sensiveis (21/FTP, 23/Telnet, 445/SMB ou 3389/RDP).";
            f.evidence.add("Frames observados: " + joinFrameList(insecurePortFrames));
            f.displayFilter = "tcp.port == 21 || tcp.port == 23 || tcp.port == 445 || tcp.port == 3389";
            f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"tcp.port == 21 || tcp.port == 23 || tcp.port == 445 || tcp.port == 3389\"";
            f.mitreAttack = "T1021 (Remote Services)";
            f.impact = "Servicos administrativos ou legados expostos na LAN ampliam a superficie de movimentacao lateral.";
            f.mitigation.add("Desativar Telnet e FTP; restringir SMB/RDP no firewall local.");
            findings.add(f);
        }

        for (Map.Entry<String, Set<Integer>> entry : synTargetsBySrc.entrySet()) {
            if (entry.getValue().size() >= 5) {
                Finding f = new Finding();
                f.id = "port-scan-" + entry.getKey().replace('.', '-');
                f.title = "Padrao de varredura de portas (SYN) a partir de " + entry.getKey();
                f.category = "Varredura de portas";
                f.severity = "medium";
                f.confidence = "candidate";
                f.summary = "O host " + entry.getKey() + " enviou pacotes TCP SYN para " + entry.getValue().size() + " portas distintas. Valide se corresponde a auditoria autorizada ou reconhecimento.";
                f.evidence.add("IP de origem: " + entry.getKey());
                f.evidence.add("Portas distintas sondadas: " + entry.getValue().size());
                f.displayFilter = "ip.src == " + entry.getKey() + " && tcp.flags.syn == 1 && tcp.flags.ack == 0";
                f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"ip.src == " + entry.getKey() + " && tcp.flags.syn == 1 && tcp.flags.ack == 0\"";
                f.mitreAttack = "T1046 (Network Service Discovery)";
                f.impact = "Varreduras mapeiam servicos ativos antes de tentativas de exploracao.";
                f.mitigation.add("Confirmar se a origem pertence ao proprio Radar autorizado do laboratorio.");
                f.mitigation.add("Limitar portas expostas e monitorar origens desconhecidas.");
                findings.add(f);
            }
        }

        for (Map.Entry<String, Set<String>> arp : arpIpToMacs.entrySet()) {
            if (arp.getValue().size() > 1) {
                Finding f = new Finding();
                f.id = "arp-conflict-" + arp.getKey().replace('.', '-');
                f.title = "Conflito IP-MAC em ARP para " + arp.getKey();
                f.category = "ARP spoofing";
                f.severity = "high";
                f.confidence = "candidate";
                f.summary = "Multiplos enderecos MAC anunciaram o IP " + arp.getKey() + ": " + String.join(", ", arp.getValue()) + ".";
                f.evidence.add("IP: " + arp.getKey());
                f.evidence.add("MACs: " + String.join(", ", arp.getValue()));
                f.displayFilter = "arp.src.proto_ipv4 == " + arp.getKey();
                f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"arp.src.proto_ipv4 == " + arp.getKey() + "\"";
                f.mitreAttack = "T1557.002 (ARP Cache Poisoning)";
                f.impact = "Pode indicar envenenamento de cache ARP para interceptacao Man-in-the-Middle.";
                f.mitigation.add("Habilitar Dynamic ARP Inspection (DAI) no switch e conferir se ha failover legitimo.");
                findings.add(f);
            }
        }

        if (!dnsLongFrames.isEmpty()) {
            Finding f = new Finding();
            f.id = "dns-oversized";
            f.title = "Consultas DNS acima de 160 bytes (" + dnsLongFrames.size() + " frame(s))";
            f.category = "Tunelamento DNS";
            f.severity = "low";
            f.confidence = "unresolved";
            f.summary = "Pacotes DNS extensos podem ser respostas TXT/DNSSEC legitimas ou sinais iniciais de tunelamento.";
            f.evidence.add("Frames: " + joinFrameList(dnsLongFrames));
            f.displayFilter = "dns && frame.len > 160";
            f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"dns && frame.len > 160\"";
            f.mitreAttack = "T1071.004 (DNS)";
            f.impact = "Tunelamento DNS pode contornar controles de perimetro para exfiltracao.";
            f.mitigation.add("Analisar os dominios consultados e a entropia dos subdominios.");
            findings.add(f);
        }

        double durationSec = (firstTsUsec >= 0 && lastTsUsec >= firstTsUsec)
                ? (lastTsUsec - firstTsUsec) / 1_000_000.0 : 0.0;

        return buildAnalysisJson(fileName, sourceLabel, packets, totalBytes, durationSec,
                protocolCounts, hostPacketCounts, conversationCounts, timelineBuckets, findings);
    }

    private static ParsedPacket dissectFrame(byte[] frame, int linkType, int frameNo, double relSec, int origLen) {
        ParsedPacket p = new ParsedPacket();
        p.frameNumber = frameNo;
        p.relTimeSec = relSec;
        p.length = origLen;

        int l3Offset = -1;
        int etherType = 0;

        if (linkType == 1 && frame.length >= 14) {
            etherType = ((frame[12] & 0xff) << 8) | (frame[13] & 0xff);
            l3Offset = 14;
            if (etherType == 0x8100 && frame.length >= 18) {
                etherType = ((frame[16] & 0xff) << 8) | (frame[17] & 0xff);
                l3Offset = 18;
            }
        } else if (linkType == 0 && frame.length >= 4) {
            int family = ByteBuffer.wrap(frame, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            if (family == 2) {
                etherType = 0x0800;
                l3Offset = 4;
            }
        }

        if (etherType == 0x0806 && l3Offset >= 0 && frame.length >= l3Offset + 28) {
            p.protocol = "ARP";
            int op = ((frame[l3Offset + 6] & 0xff) << 8) | (frame[l3Offset + 7] & 0xff);
            String senderMac = formatMac(frame, l3Offset + 8);
            p.srcIp = formatIpv4(frame, l3Offset + 14);
            p.dstIp = formatIpv4(frame, l3Offset + 24);
            p.payloadPreview = senderMac;
            p.info = (op == 1 ? "Who has " + p.dstIp + "? Tell " + p.srcIp : p.srcIp + " is at " + senderMac);
            return p;
        }

        if (etherType == 0x0800 && l3Offset >= 0 && frame.length >= l3Offset + 20) {
            int ihl = (frame[l3Offset] & 0x0f) * 4;
            int proto = frame[l3Offset + 9] & 0xff;
            p.srcIp = formatIpv4(frame, l3Offset + 12);
            p.dstIp = formatIpv4(frame, l3Offset + 16);
            int l4Offset = l3Offset + ihl;

            if (proto == 1) {
                p.protocol = "ICMP";
                p.info = "ICMP " + p.srcIp + " -> " + p.dstIp;
                return p;
            }
            if (proto == 17 && frame.length >= l4Offset + 8) {
                p.srcPort = ((frame[l4Offset] & 0xff) << 8) | (frame[l4Offset + 1] & 0xff);
                p.dstPort = ((frame[l4Offset + 2] & 0xff) << 8) | (frame[l4Offset + 3] & 0xff);
                if (p.srcPort == 53 || p.dstPort == 53) {
                    p.protocol = "DNS";
                    p.info = "DNS (" + p.srcPort + " -> " + p.dstPort + ")";
                } else {
                    p.protocol = "UDP";
                    p.info = "UDP " + p.srcPort + " -> " + p.dstPort + " Len=" + (frame.length - l4Offset - 8);
                }
                return p;
            }
            if (proto == 6 && frame.length >= l4Offset + 20) {
                p.srcPort = ((frame[l4Offset] & 0xff) << 8) | (frame[l4Offset + 1] & 0xff);
                p.dstPort = ((frame[l4Offset + 2] & 0xff) << 8) | (frame[l4Offset + 3] & 0xff);
                int dataOffset = ((frame[l4Offset + 12] >> 4) & 0x0f) * 4;
                p.tcpFlags = frame[l4Offset + 13] & 0xff;
                int payloadStart = l4Offset + dataOffset;
                int payloadLen = Math.max(0, frame.length - payloadStart);

                String text = "";
                if (payloadLen > 0 && payloadStart < frame.length) {
                    text = sanitizeAscii(frame, payloadStart, Math.min(payloadLen, 320));
                }

                if (payloadLen > 0 && (text.startsWith("GET ") || text.startsWith("POST ") || text.startsWith("HTTP/"))) {
                    p.protocol = "HTTP";
                    String firstLine = text.split("\\r?\\n")[0];
                    p.info = firstLine.length() > 110 ? firstLine.substring(0, 110) + "..." : firstLine;
                    p.payloadPreview = text;
                } else if (p.srcPort == 443 || p.dstPort == 443) {
                    p.protocol = "TLS";
                    p.info = "TLS " + p.srcPort + " -> " + p.dstPort + " [" + describeTcpFlags(p.tcpFlags) + "]";
                } else if (p.srcPort == 23 || p.dstPort == 23) {
                    p.protocol = "TELNET";
                    p.info = "Telnet " + p.srcPort + " -> " + p.dstPort;
                    p.payloadPreview = text;
                } else if (p.srcPort == 21 || p.dstPort == 21) {
                    p.protocol = "FTP";
                    p.info = "FTP " + p.srcPort + " -> " + p.dstPort;
                    p.payloadPreview = text;
                } else {
                    p.protocol = "TCP";
                    p.info = p.srcPort + " -> " + p.dstPort + " [" + describeTcpFlags(p.tcpFlags) + "] Len=" + payloadLen;
                    p.payloadPreview = text;
                }
                return p;
            }
            p.protocol = "IPv4";
            p.info = "IPv4 proto=" + proto;
            return p;
        }

        if (etherType == 0x86dd) {
            p.protocol = "IPv6";
            p.info = "IPv6 packet Len=" + origLen;
            return p;
        }

        p.protocol = "ETH";
        p.info = "Ethernet frame Len=" + origLen;
        return p;
    }

    private static String buildAnalysisJson(String fileName, String sourceLabel, List<ParsedPacket> packets,
                                            long totalBytes, double durationSec,
                                            Map<String, Integer> protocolCounts,
                                            Map<String, Integer> hostPacketCounts,
                                            Map<String, Integer> conversationCounts,
                                            Map<Integer, int[]> timelineBuckets,
                                            List<Finding> findings) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"ok\":true,");
        sb.append("\"fileName\":\"").append(esc(fileName)).append("\",");
        sb.append("\"source\":\"").append(esc(sourceLabel)).append("\",");
        sb.append("\"summary\":{");
        sb.append("\"packetCount\":").append(packets.size()).append(",");
        sb.append("\"totalBytes\":").append(totalBytes).append(",");
        sb.append("\"hostCount\":").append(hostPacketCounts.size()).append(",");
        sb.append("\"protocolCount\":").append(protocolCounts.size()).append(",");
        sb.append("\"findingCount\":").append(findings.size()).append(",");
        sb.append(String.format(Locale.US, "\"durationSeconds\":%.3f", durationSec));
        sb.append("},");

        List<Map.Entry<String, Integer>> protos = new ArrayList<>(protocolCounts.entrySet());
        protos.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        sb.append("\"protocols\":[");
        for (int i = 0; i < protos.size(); i++) {
            if (i > 0) sb.append(",");
            Map.Entry<String, Integer> e = protos.get(i);
            double pct = packets.isEmpty() ? 0.0 : (e.getValue() * 100.0) / packets.size();
            sb.append(String.format(Locale.US, "{\"name\":\"%s\",\"count\":%d,\"percent\":%.1f}",
                    esc(e.getKey()), e.getValue(), pct));
        }
        sb.append("],");

        List<Map.Entry<String, Integer>> hosts = new ArrayList<>(hostPacketCounts.entrySet());
        hosts.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        sb.append("\"hosts\":[");
        for (int i = 0; i < Math.min(hosts.size(), 40); i++) {
            if (i > 0) sb.append(",");
            Map.Entry<String, Integer> e = hosts.get(i);
            sb.append("{\"ip\":\"").append(esc(e.getKey())).append("\",\"packets\":").append(e.getValue()).append("}");
        }
        sb.append("],");

        List<Map.Entry<String, Integer>> convs = new ArrayList<>(conversationCounts.entrySet());
        convs.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        sb.append("\"conversations\":[");
        for (int i = 0; i < Math.min(convs.size(), 40); i++) {
            if (i > 0) sb.append(",");
            Map.Entry<String, Integer> e = convs.get(i);
            String[] parts = e.getKey().split(" -> ");
            sb.append("{\"src\":\"").append(esc(parts[0]))
              .append("\",\"dst\":\"").append(esc(parts.length > 1 ? parts[1] : ""))
              .append("\",\"packets\":").append(e.getValue()).append("}");
        }
        sb.append("],");

        List<Integer> secs = new ArrayList<>(timelineBuckets.keySet());
        Collections.sort(secs);
        sb.append("\"timeline\":[");
        for (int i = 0; i < secs.size(); i++) {
            if (i > 0) sb.append(",");
            int sec = secs.get(i);
            int[] vals = timelineBuckets.get(sec);
            sb.append("{\"second\":").append(sec)
              .append(",\"label\":\"T+").append(sec).append("s\"")
              .append(",\"packets\":").append(vals[0])
              .append(",\"bytes\":").append(vals[1]).append("}");
        }
        sb.append("],");

        sb.append("\"findings\":[");
        for (int i = 0; i < findings.size(); i++) {
            if (i > 0) sb.append(",");
            Finding f = findings.get(i);
            sb.append("{");
            sb.append("\"id\":\"").append(esc(f.id)).append("\",");
            sb.append("\"title\":\"").append(esc(f.title)).append("\",");
            sb.append("\"category\":\"").append(esc(f.category)).append("\",");
            sb.append("\"severity\":\"").append(esc(f.severity)).append("\",");
            sb.append("\"confidence\":\"").append(esc(f.confidence)).append("\",");
            sb.append("\"summary\":\"").append(esc(f.summary)).append("\",");
            sb.append("\"displayFilter\":\"").append(esc(f.displayFilter)).append("\",");
            sb.append("\"tsharkCommand\":\"").append(esc(f.tsharkCommand)).append("\",");
            sb.append("\"mitreAttack\":\"").append(esc(f.mitreAttack)).append("\",");
            sb.append("\"impact\":\"").append(esc(f.impact)).append("\",");
            sb.append("\"evidence\":").append(toJsonStringArray(f.evidence)).append(",");
            sb.append("\"mitigation\":").append(toJsonStringArray(f.mitigation));
            sb.append("}");
        }
        sb.append("],");

        sb.append("\"packets\":[");
        int limit = Math.min(packets.size(), 150);
        for (int i = 0; i < limit; i++) {
            if (i > 0) sb.append(",");
            ParsedPacket p = packets.get(i);
            sb.append("{");
            sb.append("\"frame\":").append(p.frameNumber).append(",");
            sb.append(String.format(Locale.US, "\"time\":%.4f,", p.relTimeSec));
            sb.append("\"src\":\"").append(esc(p.srcIp)).append("\",");
            sb.append("\"dst\":\"").append(esc(p.dstIp)).append("\",");
            sb.append("\"srcPort\":").append(p.srcPort).append(",");
            sb.append("\"dstPort\":").append(p.dstPort).append(",");
            sb.append("\"protocol\":\"").append(esc(p.protocol)).append("\",");
            sb.append("\"length\":").append(p.length).append(",");
            sb.append("\"info\":\"").append(esc(p.info)).append("\",");
            sb.append("\"payload\":\"").append(esc(p.payloadPreview)).append("\"");
            sb.append("}");
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String formatIpv4(byte[] buf, int offset) {
        return (buf[offset] & 0xff) + "." + (buf[offset + 1] & 0xff) + "." +
               (buf[offset + 2] & 0xff) + "." + (buf[offset + 3] & 0xff);
    }

    private static String formatMac(byte[] buf, int offset) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            if (i > 0) sb.append(":");
            sb.append(String.format("%02x", buf[offset + i] & 0xff));
        }
        return sb.toString();
    }

    private static String describeTcpFlags(int flags) {
        List<String> names = new ArrayList<>();
        if ((flags & 0x02) != 0) names.add("SYN");
        if ((flags & 0x10) != 0) names.add("ACK");
        if ((flags & 0x08) != 0) names.add("PSH");
        if ((flags & 0x01) != 0) names.add("FIN");
        if ((flags & 0x04) != 0) names.add("RST");
        return names.isEmpty() ? "NONE" : String.join(",", names);
    }

    private static String sanitizeAscii(byte[] buf, int offset, int len) {
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len && (offset + i) < buf.length; i++) {
            int c = buf[offset + i] & 0xff;
            if (c == '\r' || c == '\n' || c == '\t' || (c >= 32 && c <= 126)) sb.append((char) c);
            else sb.append('.');
        }
        return sb.toString();
    }

    private static String joinFrameList(List<Integer> frames) {
        StringBuilder sb = new StringBuilder();
        int max = Math.min(frames.size(), 12);
        for (int i = 0; i < max; i++) {
            if (i > 0) sb.append(", ");
            sb.append("#").append(frames.get(i));
        }
        if (frames.size() > max) sb.append(" (+").append(frames.size() - max).append(")");
        return sb.toString();
    }

    private static String toJsonStringArray(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(esc(items.get(i))).append("\"");
        }
        sb.append("]");
        return sb.toString();
    }

    public static String esc(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"': sb.append("\\\""); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 32) sb.append(' ');
                    else sb.append(c);
            }
        }
        return sb.toString();
    }
}
