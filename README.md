# PAINEL_WSHARK — Painel Web Blue Team & Radar LAN (Wireshark MCP)

Painel web didático, **local-first (`127.0.0.1:4173`)**, desenvolvido em **Java puro (zero dependências externas)** para visualização de tráfego de rede, mapeamento da sub-rede local e triagem forense de pacotes integrado ao [**Wireshark MCP**](https://github.com/bx33661/Wireshark-MCP) (`tshark`).

- **Disciplina:** Redes de Computadores — 4º período de Engenharia de Software (Faculdade FANS)
- **Orientador:** Prof. Jhones Sena
- **Autor:** Pedro Winckler

---

## Principais Recursos

- **Estado Inicial Limpo (Zero Alucinação):** exibe apenas os dados reais da interface ativa do sistema (IPv4, sub-rede e status do `wireshark-mcp`) até que uma captura ou varredura real seja executada.
- **Radar Topológico 360° (`<canvas>`) + Grafo IP:**
  - Anel interno: Gateways / Roteadores;
  - Anel intermediário: Estações e host local;
  - Anel externo: Dispositivos com MAC privado/randomizado (detecção via bit IEEE 802.3 U/L `byte[0] & 0x02`).
- **Radar LAN Passivo (ARP) e Ativo (ARP + Portas TCP) com Geração de `.pcap` Real:**
  - Descobre hosts privados (`RFC 1918`), opcionalmente verifica portas TCP comuns e serializa os quadros Ethernet/ARP/IPv4/TCP (com checksum RFC 1071) em um arquivo `.pcap` válido em `data/captures/`.
- **Triagem Blue Team + Gaveta Forense de Evidências:**
  - Separa observação de hipótese (`confirmed`, `candidate` e `unresolved`);
  - Cada achado apresenta evidências/frames, **Filtro de Exibição do Wireshark** copiável, **Comando `tshark` equivalente**, técnica **MITRE ATT&CK**, impacto e mitigação.
- **Inspetor de Pacotes & Verificação Manual de Host:**
  - Tabela filtrável de frames dissecados com visualização de payload;
  - Sondagem TCP pontual para qualquer IPv4 privado autorizado (`/api/radar/verify-host`).
- **Integração Nativa com Wireshark MCP (JSON-RPC 2.0 sobre `stdio`):**
  - Auto-detecta `C:\Program Files\Wireshark` no Windows, confina arquivos em `data/captures/` (`WIRESHARK_MCP_ALLOWED_DIRS`) e ativa captura ao vivo (`wireshark_capture`) e os 7 detectores quando `wireshark-mcp` está disponível.

---

## Estrutura de Diretórios

```text
painel-wshark-mcp/
├── .env.example
├── .gitignore
├── README.md
├── data/
│   └── captures/
│       └── .gitkeep           # Diretório confinado para capturas .pcap/.pcapng
├── server/
│   ├── Main.java              # Servidor HTTP local-first (127.0.0.1:4173) e API REST
│   ├── RadarService.java      # Descoberta ARP, bit U/L, sondagem TCP e escritor libpcap
│   ├── PcapAnalyzer.java      # Leitor/dissecador libpcap v2.4 e detectores Blue Team
│   └── McpClient.java         # Cliente JSON-RPC 2.0 sobre stdio para wireshark-mcp
├── public/
│   ├── index.html             # Interface SOC / Blue Team + Gaveta Forense
│   ├── styles.css             # Tema escuro responsivo
│   └── app.js                 # Radar 360°, I/O Graph, Donut, Topologia e Inspetor
└── test/
    └── RadarAndPcapTest.java  # Suíte de testes automatizados
```

---

## Como Executar

### Pré-requisitos
- **Java JDK 11+** (testado no OpenJDK 21 — não requer `npm install` nem bibliotecas externas).
- *(Opcional, para captura promíscua ao vivo via `dumpcap`)*: Wireshark (`tshark`) e `pip install "wireshark-mcp[index]"`.

### Compilar e iniciar

```powershell
javac -encoding UTF-8 -d out server/Main.java server/RadarService.java server/PcapAnalyzer.java server/McpClient.java
java -cp out Main
```

Abra no navegador: `http://127.0.0.1:4173`

### Executar testes automatizados

```powershell
javac -encoding UTF-8 -cp out -d out test/RadarAndPcapTest.java
java -cp out RadarAndPcapTest
```

---

## Variáveis de Ambiente Opcionais

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `HOST` | `127.0.0.1` | Endereço de bind do servidor local |
| `PORT` | `4173` | Porta HTTP do painel |
| `WIRESHARK_MCP_COMMAND` | `wireshark-mcp` | Executável do servidor Wireshark MCP |
| `WIRESHARK_MCP_ARGS` | `serve --profile full` | Perfil do servidor MCP |

---

## Segurança e Privacidade

- Bind padrão restrito a `127.0.0.1` (nenhum pacote é enviado para serviços externos).
- Capturas `.pcap`/`.pcapng`/`.cap` ficam confinadas em `data/captures/` com proteção contra *path traversal* e bloqueadas no `.gitignore`.
- Radar LAN, verificação de host e captura ao vivo exigem consentimento explícito (`consent=true`).
