<<<<<<< HEAD
# GWT-RPC Tools — Burp Suite Extension

A Burp Suite extension for penetration testing of GWT-RPC (Google Web Toolkit Remote Procedure Call) applications.

GWT-RPC uses a proprietary pipe-delimited wire format that is difficult to work with using Burp's native tools. This extension adds a dedicated tab with four purpose-built components covering the full GWT-RPC pentest workflow.

---

## Features

### Proxy Tab
- Captures all GWT-RPC traffic (`Content-Type: text/x-gwt-rpc`) passing through Burp Proxy
- Displays request/response history in a clean, filtered table
- Send any entry to Intruder or Repeater with one click
- Right-click context menu integration in Burp's native Proxy History

### Repeater Tab
- GWT-RPC-aware request editor
- Parses pipe-separated payload into an editable field table
- "Apply Fields → Request" rebuilds the raw payload with correct `Content-Length`
- Request history with full response viewer

### Intruder Tab
- Sniper-mode fuzzer with native GWT-RPC field awareness
- Multi-field payload marking (Ctrl+click to select multiple fields, highlighted in yellow)
- Each attack opens in a **separate window** with its own thread — run multiple attacks simultaneously
- Load payloads from file or paste directly
- Results table with status code, response length, and per-row response viewer
- Attack manager in the main tab tracks all active/completed attacks

### Analyzer Tab

**RPC Map (live)**
- Automatically builds a map of all GWT-RPC services and methods from real browser traffic
- Records: service FQN, method name, parameter types (with GWT serialization hashes), host, URL, call count
- Send real captured requests or generated skeletons to Repeater or Intruder
- Export map to file

**Cache.js Parser**
- Captures `*.cache.js` files automatically via Proxy (strips cache headers to force 200 response)
- Manual load from file (for files served from browser cache)
- Two-mode parser:
  - **Unobfuscated**: extracts services, methods, parameter types and serializable types from readable GWT JS patterns
  - **Obfuscated**: best-effort extraction of FQN class names, type hashes and endpoints
- Results across five sub-tabs: Report, Services, Methods, Types, Endpoints, Beautified JS
- Export full analysis report to file
- Export type list as wordlist (ready for Intruder)
- Build skeleton GWT-RPC requests from discovered services/methods → send to Repeater or Intruder

---

## Pentest Use Cases

| Finding | How |
|---|---|
| Information Disclosure | `*.cache.js` reveals internal Java class names, method signatures, package structure |
| Missing Function Level Access Control | Discover methods not exposed in UI via Cache.js Parser or RPC Map; test with low-privilege session |
| IDOR | Parse payload fields in Repeater, modify object ID, compare responses |
| Type Confusion | Export type wordlist from Cache.js Parser; fuzz type field in Intruder |

---

## Requirements

- Burp Suite Professional (2023.12+)
- Java 21
- Maven 3.6+

---

## Build

```bash
git clone https://github.com/YOUR_USERNAME/gwt-burp.git
cd gwt-burp
mvn clean package
```

The compiled JAR will be at `target/gwt-burp-1.0.0.jar`.

---

## Installation

1. Open Burp Suite
2. Go to **Extensions → Add**
3. Set **Extension type** to `Java`
4. Select `target/gwt-burp-1.0.0.jar`
5. Click **Next** — the **GWT-RPC** tab will appear in the Burp Suite main tab bar

---

## Usage

### Basic workflow

```
Browse target application
  → Proxy tab captures GWT-RPC traffic
  → Analyzer → RPC Map builds service/method map automatically

Identify interesting method
  → Send to Repeater (manual testing)
  → Send to Intruder (fuzzing)

Load *.cache.js (auto-captured or from file)
  → Analyzer → Cache.js Parser
  → Review Services, Methods, Types
  → Export types as wordlist
  → Build skeleton request → Intruder
```

### GWT-RPC payload format reference

```
7|0|N|baseUrl|policyHash|serviceFqn|methodName|paramType1/hash|...|paramCount|params...|
     ^         ^          ^          ^           ^
     table     token[3]   token[5]   token[6]    token[7..]
     size
```

- `token[5]` — service interface FQN (e.g. `com.example.UserService`)
- `token[6]` — method name (e.g. `getUser`)
- `token[7..]` — parameter types with GWT serialization hashes (e.g. `java.lang.String/2004016611`)
- GWT server validates type hashes during deserialization — use exact `Type/hash` strings from Cache.js Parser output

### Tips

- **304 responses for `*.cache.js`**: the extension automatically strips `If-None-Match` and `If-Modified-Since` headers to force a full 200 response. If the file is still not captured, use **"Load from file"** — save the response body from Burp Proxy History and load it manually.
- **Obfuscated applications**: the Cache.js Parser will detect obfuscation and switch to best-effort mode. Use **RPC Map (live)** as the primary discovery method — it works regardless of obfuscation level since it reads actual traffic.
- **Multiple simultaneous Intruder attacks**: each "Send to Intruder" opens a new attack window. All attacks run independently in separate threads.

---

## Project Structure

```
gwt-burp/
├── pom.xml
└── src/main/
    ├── java/com/gwtrpc/
    │   ├── GwtRpcExtension.java      # Entry point, Montoya API registration
    │   ├── GwtRpcProxyTab.java       # Proxy tab + HttpHandler
    │   ├── GwtRpcIntruderTab.java    # Intruder tab (attack manager)
    │   ├── GwtRpcAttackWindow.java   # Individual attack window
    │   ├── GwtRpcRepeaterTab.java    # Repeater tab
    │   ├── GwtRpcAnalyzerTab.java    # Analyzer tab (RPC Map + Cache.js Parser)
    │   ├── GwtRpcCacheParser.java    # 5-stage cache.js analysis pipeline
    │   └── GwtRpcHttpUtil.java       # Shared HTTP utilities
    └── resources/META-INF/services/
        └── burp.api.montoya.BurpExtension
```

---

## License

MIT License — see [LICENSE](LICENSE) file.

---

## Author

Jakub — Security Researcher & Penetration Tester  
HackerOne: [simpletester](https://hackerone.com/simpletester)  
Blog: [code610.blogspot.com](https://code610.blogspot.com)

---

*Built for real-world GWT-RPC penetration testing. Use responsibly and only against systems you are authorized to test.*
=======
# GWT-Burp
Burp extension for pentesting GWT-RPC 
>>>>>>> f1c18ca682023a15806ef1ef1124836e96c3bcf0
