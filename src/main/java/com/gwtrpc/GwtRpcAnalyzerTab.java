package com.gwtrpc;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.File;
import java.io.FileWriter;
import java.nio.file.Files;
import java.util.*;
import java.util.List;

public class GwtRpcAnalyzerTab implements ProxyResponseHandler, ProxyRequestHandler {

    private final MontoyaApi api;
    private final JPanel     mainPanel;

    private GwtRpcRepeaterTab repeaterTab;
    private GwtRpcIntruderTab intruderTab;

    // ================================================================== //
    //  Sekcja 1: Cache.js Parser                                          //
    // ================================================================== //

    private final DefaultTableModel fileTableModel;
    private final JTable            fileTable;
    private final List<CapturedFile> capturedFiles = new ArrayList<>();

    // Detail tabs
    private final JTextArea         beautifiedArea;
    private final DefaultTableModel serviceTableModel;
    private final JTable            serviceTable;
    private final DefaultTableModel methodTableModel;
    private final JTable            methodTable;
    private final DefaultTableModel typeTableModel;
    private final JTable            typeTable;
    private final DefaultTableModel endpointTableModel;
    private final JTable            endpointTable;
    private final JTextArea         reportArea;
    private final JLabel            modeLabel;

    private GwtRpcCacheParser.ParseResult currentResult = null;

    private record CapturedFile(String url, int size, GwtRpcCacheParser.ParseResult result) {}

    // ================================================================== //
    //  Sekcja 2: RPC Map (live)                                           //
    // ================================================================== //

    private final Map<String, RpcMapEntry> rpcMap = new LinkedHashMap<>();
    private final DefaultTableModel rpcMapTableModel;
    private final JTable            rpcMapTable;
    private final JTextArea         rpcMapDetailArea;

    private static class RpcMapEntry {
        final String serviceFqn, methodName, serviceUrl, host;
        final boolean https;
        final List<String> paramTypes;
        int    callCount = 0;
        String lastRawRequest = "";

        RpcMapEntry(String serviceFqn, String methodName, List<String> paramTypes,
                    String serviceUrl, String host, boolean https) {
            this.serviceFqn = serviceFqn;
            this.methodName = methodName;
            this.paramTypes = paramTypes;
            this.serviceUrl = serviceUrl;
            this.host       = host;
            this.https      = https;
        }
    }

    // ================================================================== //
    //  Constructor                                                         //
    // ================================================================== //

    public GwtRpcAnalyzerTab(MontoyaApi api) {
        this.api = api;

        // ===== Cache.js Parser UI =====

        fileTableModel = new DefaultTableModel(
            new String[]{"#", "URL", "Size", "Mode", "Services", "Methods", "Types"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        fileTable = new JTable(fileTableModel);
        fileTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        fileTable.getColumnModel().getColumn(0).setMaxWidth(40);
        fileTable.getColumnModel().getColumn(2).setMaxWidth(70);
        fileTable.getColumnModel().getColumn(3).setMaxWidth(110);
        fileTable.getColumnModel().getColumn(4).setMaxWidth(70);
        fileTable.getColumnModel().getColumn(5).setMaxWidth(70);
        fileTable.getColumnModel().getColumn(6).setMaxWidth(60);
        fileTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showFileDetails();
        });

        // Detail areas
        beautifiedArea = mono(false);
        reportArea     = mono(false);
        modeLabel      = new JLabel("Mode: —");
        modeLabel.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));

        serviceTableModel = new DefaultTableModel(
            new String[]{"Service (FQN)", "Relative URL"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        serviceTable = new JTable(serviceTableModel);
        serviceTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

        methodTableModel = new DefaultTableModel(
            new String[]{"Method", "Parameter Types", "Service"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        methodTable = new JTable(methodTableModel);
        methodTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

        typeTableModel = new DefaultTableModel(new String[]{"Type (FQN/hash)"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        typeTable = new JTable(typeTableModel);

        endpointTableModel = new DefaultTableModel(new String[]{"Endpoint URL"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        endpointTable = new JTable(endpointTableModel);

        JTabbedPane detailPane = new JTabbedPane();
        detailPane.addTab("Report",        new JScrollPane(reportArea));
        detailPane.addTab("Services",      new JScrollPane(serviceTable));
        detailPane.addTab("Methods",       new JScrollPane(methodTable));
        detailPane.addTab("Types",         new JScrollPane(typeTable));
        detailPane.addTab("Endpoints",     new JScrollPane(endpointTable));
        detailPane.addTab("Beautified JS", new JScrollPane(beautifiedArea));

        // Toolbar
        JButton clearBtn     = new JButton("Clear");
        JButton loadFileBtn  = new JButton("Load *.cache.js from file…");
        JButton saveBtn      = new JButton("Save Report…");
        JButton saveTypesBtn = new JButton("Export Types as Wordlist…");
        JButton buildRepBtn  = new JButton("Build → Repeater");
        JButton buildIntBtn  = new JButton("Build → Intruder");

        clearBtn.addActionListener(e     -> clearFiles());
        loadFileBtn.addActionListener(e  -> loadCacheJsFromFile());
        saveBtn.addActionListener(e      -> saveReport());
        saveTypesBtn.addActionListener(e -> saveTypesWordlist());
        buildRepBtn.addActionListener(e  -> buildFromCache(false));
        buildIntBtn.addActionListener(e  -> buildFromCache(true));

        JPanel cacheToolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        cacheToolbar.add(new JLabel("Captured *.cache.js:"));
        cacheToolbar.add(clearBtn);
        cacheToolbar.add(loadFileBtn);
        cacheToolbar.add(modeLabel);
        cacheToolbar.add(saveBtn);
        cacheToolbar.add(saveTypesBtn);
        cacheToolbar.add(buildRepBtn);
        cacheToolbar.add(buildIntBtn);

        JPanel filePanel = new JPanel(new BorderLayout());
        filePanel.add(cacheToolbar,                BorderLayout.NORTH);
        filePanel.add(new JScrollPane(fileTable),  BorderLayout.CENTER);
        filePanel.setPreferredSize(new Dimension(0, 140));

        JSplitPane cacheSplit = new JSplitPane(
            JSplitPane.VERTICAL_SPLIT, filePanel, detailPane);
        cacheSplit.setResizeWeight(0.25);

        JPanel cachePanel = new JPanel(new BorderLayout());
        cachePanel.add(cacheSplit, BorderLayout.CENTER);

        // ===== RPC Map UI =====

        rpcMapTableModel = new DefaultTableModel(
            new String[]{"#", "Service (FQN)", "Method", "Params", "Calls", "Host"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        rpcMapTable = new JTable(rpcMapTableModel);
        rpcMapTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        rpcMapTable.getColumnModel().getColumn(0).setMaxWidth(40);
        rpcMapTable.getColumnModel().getColumn(4).setMaxWidth(50);

        rpcMapDetailArea = mono(false);
        rpcMapTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showRpcMapDetail();
        });

        JSplitPane rpcSplit = new JSplitPane(
            JSplitPane.HORIZONTAL_SPLIT,
            new JScrollPane(rpcMapTable),
            new JScrollPane(rpcMapDetailArea));
        rpcSplit.setResizeWeight(0.6);
        rpcSplit.setBorder(BorderFactory.createTitledBorder("Discovered GWT-RPC Services & Methods"));

        JButton clearMapBtn  = new JButton("Clear Map");
        JButton sendRepBtn   = new JButton("Send to Repeater");
        JButton sendIntBtn   = new JButton("Send to Intruder");
        JButton buildRepBtn2 = new JButton("Build Skeleton → Repeater");
        JButton buildIntBtn2 = new JButton("Build Skeleton → Intruder");
        JButton saveMapBtn   = new JButton("Save Map…");

        clearMapBtn.addActionListener(e  -> clearRpcMap());
        sendRepBtn.addActionListener(e   -> sendRealRequest(false));
        sendIntBtn.addActionListener(e   -> sendRealRequest(true));
        buildRepBtn2.addActionListener(e -> buildFromMap(false));
        buildIntBtn2.addActionListener(e -> buildFromMap(true));
        saveMapBtn.addActionListener(e   -> saveRpcMap());

        JPanel rpcToolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        rpcToolbar.add(clearMapBtn);
        rpcToolbar.add(new JLabel(" | Real: "));
        rpcToolbar.add(sendRepBtn);
        rpcToolbar.add(sendIntBtn);
        rpcToolbar.add(new JLabel(" | Skeleton: "));
        rpcToolbar.add(buildRepBtn2);
        rpcToolbar.add(buildIntBtn2);
        rpcToolbar.add(saveMapBtn);

        JPanel rpcPanel = new JPanel(new BorderLayout());
        rpcPanel.add(rpcToolbar, BorderLayout.NORTH);
        rpcPanel.add(rpcSplit,   BorderLayout.CENTER);

        // ===== Main tabs =====
        JTabbedPane analyzerPane = new JTabbedPane();
        analyzerPane.addTab("RPC Map (live)",  rpcPanel);
        analyzerPane.addTab("Cache.js Parser", cachePanel);

        mainPanel = new JPanel(new BorderLayout());
        mainPanel.add(analyzerPane, BorderLayout.CENTER);
    }

    // ================================================================== //
    //  ProxyRequestHandler — RPC Map                                      //
    // ================================================================== //

    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest intercepted) {
        processGwtRequest(intercepted);
        return ProxyRequestReceivedAction.continueWith(intercepted);
    }

    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest intercepted) {
        String path = intercepted.path();
        // Strip cache-control headers from *.cache.js requests
        // so server always returns 200 with full body instead of 304
        if (path.contains(".cache.js") && !path.contains(".nocache.js")) {
            HttpRequest modified = intercepted
                .withRemovedHeader("If-None-Match")
                .withRemovedHeader("If-Modified-Since")
                .withRemovedHeader("Cache-Control")
                .withAddedHeader("Cache-Control", "no-cache");
            return ProxyRequestToBeSentAction.continueWith(modified);
        }
        return ProxyRequestToBeSentAction.continueWith(intercepted);
    }

    private void processGwtRequest(HttpRequest req) {
        String ct = req.headerValue("Content-Type");
        if (ct == null || !ct.contains("x-gwt-rpc")) return;
        String body = req.bodyToString();
        if (body == null || body.isBlank()) return;

        List<String> tokens = GwtRpcHttpUtil.splitGwt(body);
        if (tokens.size() < 7) return;

        int tableSize;
        try { tableSize = Integer.parseInt(tokens.get(2)); }
        catch (NumberFormatException e) { return; }
        if (3 + tableSize > tokens.size()) return;

        String serviceFqn = tokens.get(5);
        String methodName = tokens.get(6);

        if (!serviceFqn.matches("(?:[a-z][a-z0-9_]*\\.)+[A-Z][A-Za-z0-9_$]*")) return;
        if (!methodName.matches("[a-zA-Z][A-Za-z0-9_]+") || methodName.contains(".")) return;

        List<String> paramTypes = new ArrayList<>();
        for (int i = 7; i < 3 + tableSize; i++) {
            String t     = tokens.get(i);
            String clean = t.contains("/") ? t.substring(0, t.indexOf('/')) : t;
            if (clean.matches("(?:[a-z][a-z0-9_]*\\.)+[A-Z][A-Za-z0-9_$]*")
                    || clean.matches("\\[L(?:[a-z][a-z0-9_]*\\.)+[A-Z][A-Za-z0-9_$]*;")) {
                paramTypes.add(t);
            }
        }

        String host    = req.httpService().host();
        String svcUrl  = req.path();
        boolean https  = req.httpService().secure();
        String rawReq  = req.toString();

        SwingUtilities.invokeLater(() ->
            updateRpcMap(serviceFqn, methodName, paramTypes, svcUrl, host, https, rawReq));
    }

    private void updateRpcMap(String serviceFqn, String methodName,
                               List<String> paramTypes, String serviceUrl,
                               String host, boolean https, String rawReq) {
        String key = serviceFqn + "|" + methodName;
        RpcMapEntry entry = rpcMap.get(key);
        if (entry == null) {
            entry = new RpcMapEntry(serviceFqn, methodName, paramTypes, serviceUrl, host, https);
            rpcMap.put(key, entry);
            entry.callCount      = 1;
            entry.lastRawRequest = rawReq;
            int row = rpcMapTableModel.getRowCount();
            rpcMapTableModel.addRow(new Object[]{
                row + 1, serviceFqn, methodName,
                String.join(", ", paramTypes), 1, host
            });
        } else {
            entry.callCount++;
            entry.lastRawRequest = rawReq;
            for (int i = 0; i < rpcMapTableModel.getRowCount(); i++) {
                if (serviceFqn.equals(rpcMapTableModel.getValueAt(i, 1))
                        && methodName.equals(rpcMapTableModel.getValueAt(i, 2))) {
                    rpcMapTableModel.setValueAt(entry.callCount, i, 4);
                    break;
                }
            }
        }
    }

    // ================================================================== //
    //  ProxyResponseHandler — cache.js                                    //
    // ================================================================== //

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse intercepted) {
        String path = intercepted.initiatingRequest().path();
        // Only *.cache.js — skip *.nocache.js (bootstrap loader, no RPC data)
        if (path.contains(".cache.js") && !path.contains(".nocache.js")) {
            int status = intercepted.statusCode();
            if (status == 304) {
                // 304 = browser cache hit, no body — log hint for user
                String host = intercepted.initiatingRequest().httpService().host();
                api.logging().logToOutput(
                    "[Analyzer] " + host + path + " returned 304 (cached). " +
                    "Use 'Load *.cache.js from file' or clear browser cache and reload.");
                return ProxyResponseReceivedAction.continueWith(intercepted);
            }
            String js = intercepted.bodyToString();
            if (js != null && !js.isBlank()) {
                String host    = intercepted.initiatingRequest().httpService().host();
                String fullUrl = host + path;
                new Thread(() -> {
                    GwtRpcCacheParser.ParseResult result =
                        GwtRpcCacheParser.parse(fullUrl, js);
                    SwingUtilities.invokeLater(() ->
                        addCapturedFile(fullUrl, js.length(), result));
                }, "gwt-analyzer-parse").start();
            }
        }
        return ProxyResponseReceivedAction.continueWith(intercepted);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse intercepted) {
        return ProxyResponseToBeSentAction.continueWith(intercepted);
    }

    // ================================================================== //
    //  Cache.js UI                                                         //
    // ================================================================== //

    private void addCapturedFile(String url, int size,
                                  GwtRpcCacheParser.ParseResult result) {
        for (CapturedFile cf : capturedFiles) { if (cf.url().equals(url)) return; }
        capturedFiles.add(new CapturedFile(url, size, result));
        fileTableModel.addRow(new Object[]{
            capturedFiles.size(), url, size,
            result.obfuscated() ? "obfuscated" : "clear",
            result.services().size(),
            result.methods().size(),
            result.types().size()
        });
        api.logging().logToOutput("[Analyzer] " + url
            + " mode=" + (result.obfuscated() ? "obf" : "clear")
            + " svc=" + result.services().size()
            + " mtd=" + result.methods().size()
            + " types=" + result.types().size());
    }

    private void showFileDetails() {
        int row = fileTable.getSelectedRow();
        if (row < 0 || row >= capturedFiles.size()) return;
        currentResult = capturedFiles.get(row).result();

        modeLabel.setText("Mode: " + (currentResult.obfuscated() ? "OBFUSCATED" : "UNOBFUSCATED"));
        modeLabel.setForeground(currentResult.obfuscated() ? Color.RED.darker() : new Color(0, 130, 0));

        serviceTableModel.setRowCount(0);
        for (var s : currentResult.services())
            serviceTableModel.addRow(new Object[]{s.fqn(), s.relativeUrl()});

        methodTableModel.setRowCount(0);
        for (var m : currentResult.methods())
            methodTableModel.addRow(new Object[]{
                m.methodName(), String.join(", ", m.paramTypes()), m.service()});

        typeTableModel.setRowCount(0);
        for (var t : currentResult.types())
            typeTableModel.addRow(new Object[]{t});

        endpointTableModel.setRowCount(0);
        for (var ep : currentResult.endpoints())
            endpointTableModel.addRow(new Object[]{ep});

        reportArea.setText(currentResult.report());
        reportArea.setCaretPosition(0);

        beautifiedArea.setText(currentResult.beautifiedJs());
        beautifiedArea.setCaretPosition(0);
    }

    private void saveReport() {
        if (currentResult == null) {
            JOptionPane.showMessageDialog(mainPanel, "Najpierw wybierz plik z tabeli.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("gwt_analysis_report.txt"));
        if (chooser.showSaveDialog(mainPanel) != JFileChooser.APPROVE_OPTION) return;
        try (FileWriter fw = new FileWriter(chooser.getSelectedFile())) {
            fw.write(currentResult.report());
            fw.write("\n\n=== BEAUTIFIED JS ===\n\n");
            fw.write(currentResult.beautifiedJs());
            JOptionPane.showMessageDialog(mainPanel, "Zapisano: " + chooser.getSelectedFile());
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(mainPanel, "Błąd zapisu: " + ex.getMessage());
        }
    }

    private void saveTypesWordlist() {
        if (currentResult == null || currentResult.types().isEmpty()) {
            JOptionPane.showMessageDialog(mainPanel, "Brak typów do eksportu.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("gwt_types_wordlist.txt"));
        if (chooser.showSaveDialog(mainPanel) != JFileChooser.APPROVE_OPTION) return;
        try (FileWriter fw = new FileWriter(chooser.getSelectedFile())) {
            for (String t : currentResult.types()) fw.write(t + "\n");
            JOptionPane.showMessageDialog(mainPanel,
                "Eksportowano " + currentResult.types().size() + " typów.");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(mainPanel, "Błąd zapisu: " + ex.getMessage());
        }
    }

    private void buildFromCache(boolean toIntruder) {
        if (currentResult == null) {
            JOptionPane.showMessageDialog(mainPanel, "Najpierw wybierz plik z tabeli.");
            return;
        }
        int svcRow = serviceTable.getSelectedRow();
        if (svcRow < 0) {
            JOptionPane.showMessageDialog(mainPanel, "Zaznacz serwis na zakładce 'Services'.");
            return;
        }
        String serviceFqn = (String) serviceTableModel.getValueAt(svcRow, 0);
        String serviceUrl = (String) serviceTableModel.getValueAt(svcRow, 1);
        if (serviceUrl == null || serviceUrl.isBlank()) serviceUrl = "/rpc";

        List<GwtRpcCacheParser.RpcMethod> svcMethods = new ArrayList<>();
        for (var m : currentResult.methods())
            if (serviceFqn.equals(m.service())) svcMethods.add(m);

        String methodName   = "methodName";
        List<String> params = new ArrayList<>();

        if (!svcMethods.isEmpty()) {
            String[] options = svcMethods.stream()
                .map(GwtRpcCacheParser.RpcMethod::toString).toArray(String[]::new);
            JList<String> list = new JList<>(options);
            list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            list.setSelectedIndex(0);
            list.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            JScrollPane scroll = new JScrollPane(list);
            scroll.setPreferredSize(new Dimension(480, Math.min(300, options.length * 22 + 10)));
            int res = JOptionPane.showConfirmDialog(mainPanel,
                scroll, "Wybierz metodę dla: " + serviceFqn,
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
            if (res != JOptionPane.OK_OPTION || list.getSelectedIndex() < 0) return;
            int choice = list.getSelectedIndex();
            methodName = svcMethods.get(choice).methodName();
            params     = svcMethods.get(choice).paramTypes();
        }

        String sourceUrl = currentResult.sourceUrl();
        String host = sourceUrl.contains("/")
            ? sourceUrl.substring(0, sourceUrl.indexOf('/')) : sourceUrl;

        sendSkeleton(host, serviceUrl, serviceFqn, methodName, params, true, toIntruder);
    }

    private void loadCacheJsFromFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Wybierz plik *.cache.js");
        chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
            "GWT cache files (*.cache.js)", "js"));
        if (chooser.showOpenDialog(mainPanel) != JFileChooser.APPROVE_OPTION) return;
        File f = chooser.getSelectedFile();
        new Thread(() -> {
            try {
                String js      = new String(Files.readAllBytes(f.toPath()),
                                            java.nio.charset.StandardCharsets.UTF_8);
                String fullUrl = f.getName();
                GwtRpcCacheParser.ParseResult result =
                    GwtRpcCacheParser.parse(fullUrl, js);
                SwingUtilities.invokeLater(() ->
                    addCapturedFile(fullUrl, js.length(), result));
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() ->
                    JOptionPane.showMessageDialog(mainPanel,
                        "Błąd odczytu pliku: " + ex.getMessage()));
            }
        }, "gwt-analyzer-load").start();
    }

    private void clearFiles() {
        capturedFiles.clear();
        fileTableModel.setRowCount(0);
        serviceTableModel.setRowCount(0);
        methodTableModel.setRowCount(0);
        typeTableModel.setRowCount(0);
        endpointTableModel.setRowCount(0);
        reportArea.setText("");
        beautifiedArea.setText("");
        currentResult = null;
        modeLabel.setText("Mode: —");
    }

    // ================================================================== //
    //  RPC Map UI                                                          //
    // ================================================================== //

    private void showRpcMapDetail() {
        int row = rpcMapTable.getSelectedRow();
        if (row < 0) { rpcMapDetailArea.setText(""); return; }
        String serviceFqn = (String) rpcMapTableModel.getValueAt(row, 1);
        String methodName = (String) rpcMapTableModel.getValueAt(row, 2);
        RpcMapEntry entry = rpcMap.get(serviceFqn + "|" + methodName);
        if (entry == null) return;
        rpcMapDetailArea.setText(
            "Service:    " + entry.serviceFqn + "\n" +
            "Method:     " + entry.methodName + "\n" +
            "Params:     " + String.join(", ", entry.paramTypes) + "\n" +
            "Host:       " + entry.host + "\n" +
            "URL:        " + entry.serviceUrl + "\n" +
            "HTTPS:      " + entry.https + "\n" +
            "Calls:      " + entry.callCount + "\n\n" +
            "=== Last captured raw request ===\n\n" +
            entry.lastRawRequest);
        rpcMapDetailArea.setCaretPosition(0);
    }

    private void sendRealRequest(boolean toIntruder) {
        int row = rpcMapTable.getSelectedRow();
        if (row < 0) { JOptionPane.showMessageDialog(mainPanel, "Zaznacz wiersz."); return; }
        String serviceFqn = (String) rpcMapTableModel.getValueAt(row, 1);
        String methodName = (String) rpcMapTableModel.getValueAt(row, 2);
        RpcMapEntry entry = rpcMap.get(serviceFqn + "|" + methodName);
        if (entry == null || entry.lastRawRequest.isBlank()) {
            JOptionPane.showMessageDialog(mainPanel, "Brak przechwyconego requestu.");
            return;
        }
        try {
            HttpRequest req = GwtRpcHttpUtil.buildRequest(entry.lastRawRequest);
            HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(req, null);
            if (toIntruder && intruderTab != null) intruderTab.loadRequest(rr);
            else if (!toIntruder && repeaterTab != null) repeaterTab.loadRequest(rr);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(mainPanel, "Błąd: " + ex.getMessage());
        }
    }

    private void buildFromMap(boolean toIntruder) {
        int row = rpcMapTable.getSelectedRow();
        if (row < 0) { JOptionPane.showMessageDialog(mainPanel, "Zaznacz wiersz."); return; }
        String serviceFqn = (String) rpcMapTableModel.getValueAt(row, 1);
        String methodName = (String) rpcMapTableModel.getValueAt(row, 2);
        RpcMapEntry entry = rpcMap.get(serviceFqn + "|" + methodName);
        if (entry == null) return;
        sendSkeleton(entry.host, entry.serviceUrl, entry.serviceFqn,
                     entry.methodName, entry.paramTypes, entry.https, toIntruder);
    }

    private void sendSkeleton(String host, String serviceUrl, String serviceFqn,
                               String methodName, List<String> params,
                               boolean https, boolean toIntruder) {
        String skeleton = GwtRpcCacheParser.buildRequestSkeleton(
            host, serviceUrl, serviceFqn, methodName, params, https);
        try {
            HttpRequest req = GwtRpcHttpUtil.buildRequest(skeleton);
            HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(req, null);
            if (toIntruder && intruderTab != null) intruderTab.loadRequest(rr);
            else if (!toIntruder && repeaterTab != null) repeaterTab.loadRequest(rr);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(mainPanel, "Błąd budowania szkieletu: " + ex.getMessage());
        }
    }

    private void saveRpcMap() {
        if (rpcMap.isEmpty()) {
            JOptionPane.showMessageDialog(mainPanel, "RPC Map jest pusta.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("gwt_rpc_map.txt"));
        if (chooser.showSaveDialog(mainPanel) != JFileChooser.APPROVE_OPTION) return;
        try (FileWriter fw = new FileWriter(chooser.getSelectedFile())) {
            fw.write("GWT-RPC Map\n===========\n\n");
            for (RpcMapEntry e : rpcMap.values()) {
                fw.write("Service:  " + e.serviceFqn + "\n");
                fw.write("Method:   " + e.methodName + "\n");
                fw.write("Params:   " + String.join(", ", e.paramTypes) + "\n");
                fw.write("Host:     " + e.host + "\n");
                fw.write("URL:      " + e.serviceUrl + "\n");
                fw.write("Calls:    " + e.callCount + "\n\n");
            }
            JOptionPane.showMessageDialog(mainPanel,
                "Zapisano " + rpcMap.size() + " wpisów.");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(mainPanel, "Błąd zapisu: " + ex.getMessage());
        }
    }

    private void clearRpcMap() {
        rpcMap.clear();
        rpcMapTableModel.setRowCount(0);
        rpcMapDetailArea.setText("");
    }

    // ================================================================== //
    //  Helpers                                                             //
    // ================================================================== //

    private JTextArea mono(boolean editable) {
        JTextArea a = new JTextArea();
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        a.setEditable(editable);
        return a;
    }

    public JComponent getUiComponent()              { return mainPanel; }
    public void setRepeaterTab(GwtRpcRepeaterTab t) { this.repeaterTab = t; }
    public void setIntruderTab(GwtRpcIntruderTab t) { this.intruderTab = t; }
}
