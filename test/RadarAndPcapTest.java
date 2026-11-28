import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class RadarAndPcapTest {

    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        testPrivateIpv4Classification();
        testMacRandomizedBit();
        testRoleClassification();
        testPortsParser();
        testPcapRoundTripAndFindings();
        System.out.println("TODOS OS " + passed + " TESTES PASSARAM.");
    }

    private static void testPrivateIpv4Classification() {
        assertTrue(RadarService.isPrivateIpv4("192.168.1.10"), "192.168.1.10 deve ser privado");
        assertTrue(RadarService.isPrivateIpv4("10.0.0.5"), "10.0.0.5 deve ser privado");
        assertTrue(RadarService.isPrivateIpv4("172.16.5.2"), "172.16.5.2 deve ser privado");
        assertTrue(!RadarService.isPrivateIpv4("8.8.8.8"), "8.8.8.8 e publico");
        assertTrue(!RadarService.isPrivateIpv4("192.168.1.255"), "broadcast nao deve ser host");
        passed++;
    }

    private static void testMacRandomizedBit() {
        assertTrue(RadarService.isLocallyAdministeredMac("02:aa:bb:cc:dd:ee"), "bit U/L 0x02 indica MAC privado");
        assertTrue(RadarService.isLocallyAdministeredMac("da:11:22:33:44:55"), "0xda tem bit U/L ativo");
        assertTrue(!RadarService.isLocallyAdministeredMac("00:1a:2b:3c:4d:5e"), "0x00 e MAC global OUI");
        passed++;
    }

    private static void testRoleClassification() {
        assertTrue(RadarService.classifyRole("192.168.1.1", false).contains("Gateway"), ".1 deve ser Gateway");
        assertTrue(RadarService.classifyRole("192.168.1.44", true).contains("Movel"), "MAC privado deve ser Movel");
        assertTrue(RadarService.classifyRole("192.168.1.20", false).contains("Estacao"), "host comum deve ser Estacao");
        passed++;
    }

    private static void testPortsParser() {
        int[] parsed = RadarService.parsePortsCsv("22, 80, 443, invalida, 99999");
        assertTrue(parsed.length == 3 && parsed[0] == 22 && parsed[1] == 80 && parsed[2] == 443, "parsePortsCsv deve filtrar portas validas");
        passed++;
    }

    private static void testPcapRoundTripAndFindings() throws Exception {
        List<RadarService.LanHost> hosts = new ArrayList<>();
        RadarService.LanHost gw = new RadarService.LanHost();
        gw.ip = "192.168.1.1";
        gw.mac = "00:11:22:33:44:55";
        gw.openPorts.add(23);
        gw.openPorts.add(80);
        hosts.add(gw);

        Path tmp = Files.createTempFile("painel-wshark-test-", ".pcap");
        try {
            RadarService.writeRadarPcap(hosts, "192.168.1.10", tmp);
            byte[] raw = Files.readAllBytes(tmp);
            assertTrue(raw.length > 24, "PCAP gerado deve ter cabecalho e pacotes");
            assertTrue((raw[0] & 0xff) == 0xd4 && (raw[1] & 0xff) == 0xc3, "Magic bytes libpcap LE devem estar presentes");

            String json = PcapAnalyzer.analyzePcapToJson(tmp, "test");
            assertTrue(json.contains("\"ok\":true"), "Analise deve retornar ok=true");
            assertTrue(json.contains("\"packetCount\":6"), "2 ARP + 4 TCP = 6 pacotes");
            assertTrue(json.contains("exposed-sensitive-ports"), "Porta 23 (Telnet) deve gerar achado Blue Team");
            assertTrue(json.contains("tshark -r"), "Achado deve incluir comando tshark reproduzivel");
        } finally {
            Files.deleteIfExists(tmp);
        }
        passed++;
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FALHA: " + msg);
    }
}
