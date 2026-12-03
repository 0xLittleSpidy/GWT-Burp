package com.gwtrpc;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * GWT-RPC Repeater.
 * Fix #4: applyFields() używa GwtRpcHttpUtil.rebuildRequest() — deterministyczne
 *         zastąpienie body po indeksie separatora, nie przez lastIndexOf().
 * Fix #3: send używa GwtRpcHttpUtil.buildRequest() z poprawnym HttpService.
 */
public class GwtRpcRepeaterTab {

    private final MontoyaApi api;
    private final JPanel     mainPanel;

    private final JTextArea        requestArea;
    private final DefaultTableModel fieldTableModel;
    private final JTable            fieldTable;
    private final JTextArea        responseArea;

    private final DefaultTableModel historyTableModel;
    private final JTable            historyTable;
    private final List<HttpRequestResponse> historyEntries = new ArrayList<>();

    private final JLabel statusLabel;

    public GwtRpcRepeaterTab(MontoyaApi api) {
        this.api = api;

        // ===== Request =====
        requestArea = mono(true);
        JScrollPane requestScroll = new JScrollPane(requestArea);
        requestScroll.setBorder(BorderFactory.createTitledBorder("Request (editable)"));

        // ===== GWT-RPC fields (editable values) =====
        fieldTableModel = new DefaultTableModel(new String[]{"#", "Value"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return c == 1; }
        };
        fieldTable = new JTable(fieldTableModel);
        fieldTable.getColumnModel().getColumn(0).setMaxWidth(40);
        fieldTable.putClientProperty("terminateEditOnFocusLost", Boolean.TRUE);

        JButton parseBtn = new JButton("Parse GWT-RPC");
        JButton applyBtn = new JButton("Apply Fields → Request");
        parseBtn.addActionListener(e -> parseFields());
        applyBtn.addActionListener(e -> applyFields());

        JPanel fBtns = new JPanel(new FlowLayout(FlowLayout.LEFT));
        fBtns.add(parseBtn);
        fBtns.add(applyBtn);

        JPanel fieldsPanel = new JPanel(new BorderLayout());
        JScrollPane fieldScroll = new JScrollPane(fieldTable);
        fieldScroll.setBorder(BorderFactory.createTitledBorder("GWT-RPC Fields (editable)"));
        fieldsPanel.add(fieldScroll, BorderLayout.CENTER);
        fieldsPanel.add(fBtns,       BorderLayout.SOUTH);

        // ===== Response =====
        responseArea = mono(false);
        JScrollPane responseScroll = new JScrollPane(responseArea);
        responseScroll.setBorder(BorderFactory.createTitledBorder("Response"));

        // ===== Top 3-way split =====
        JSplitPane leftSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, requestScroll, fieldsPanel);
        leftSplit.setResizeWeight(0.5);
        JSplitPane topSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftSplit, responseScroll);
        topSplit.setResizeWeight(0.6);
        topSplit.setPreferredSize(new Dimension(0, 360));

        // ===== History =====
        historyTableModel = new DefaultTableModel(
            new String[]{"#", "Method", "Host", "URL", "Status", "Length"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        historyTable = new JTable(historyTableModel);
        historyTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        historyTable.getColumnModel().getColumn(0).setMaxWidth(50);
        historyTable.getColumnModel().getColumn(1).setMaxWidth(70);

        historyTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) loadFromHistory();
        });

        JButton clearHistBtn = new JButton("Clear History");
        clearHistBtn.addActionListener(e -> clearHistory());

        JPanel histPanel = new JPanel(new BorderLayout());
        JScrollPane histScroll = new JScrollPane(historyTable);
        histScroll.setBorder(BorderFactory.createTitledBorder("History"));
        histPanel.add(histScroll, BorderLayout.CENTER);
        JPanel hBtns = new JPanel(new FlowLayout(FlowLayout.LEFT));
        hBtns.add(clearHistBtn);
        histPanel.add(hBtns, BorderLayout.SOUTH);

        // ===== Main vertical split =====
        JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, topSplit, histPanel);
        mainSplit.setResizeWeight(0.65);

        // ===== Toolbar =====
        JButton sendBtn = new JButton("▶ Send");
        statusLabel = new JLabel("Ready");
        sendBtn.addActionListener(e -> sendRequest());

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        toolbar.add(sendBtn);
        toolbar.add(statusLabel);

        mainPanel = new JPanel(new BorderLayout());
        mainPanel.add(toolbar,   BorderLayout.NORTH);
        mainPanel.add(mainSplit, BorderLayout.CENTER);
    }

    // ================================================================== //
    //  Parse / Apply — Fix #4                                              //
    // ================================================================== //

    private void parseFields() {
        String body = GwtRpcHttpUtil.extractBody(requestArea.getText().trim());
        fieldTableModel.setRowCount(0);
        List<String> tokens = GwtRpcHttpUtil.splitGwt(body);
        for (int i = 0; i < tokens.size(); i++) {
            fieldTableModel.addRow(new Object[]{i, tokens.get(i)});
        }
    }

    /**
     * Fix #4: pobiera aktualne wartości z tabeli, rekonstruuje body
     * przez GwtRpcHttpUtil.rebuildRequest() — nie przez lastIndexOf().
     */
    private void applyFields() {
        // Upewnij się, że edycja w tabeli jest zatwierdzona
        if (fieldTable.isEditing()) {
            fieldTable.getCellEditor().stopCellEditing();
        }

        List<String> tokens = new ArrayList<>();
        for (int i = 0; i < fieldTableModel.getRowCount(); i++) {
            Object val = fieldTableModel.getValueAt(i, 1);
            tokens.add(val != null ? val.toString() : "");
        }

        String currentRaw = requestArea.getText();
        String newRaw     = GwtRpcHttpUtil.rebuildRequest(currentRaw, tokens);
        requestArea.setText(newRaw);
        statusLabel.setText("Fields applied. Content-Length updated.");
    }

    // ================================================================== //
    //  Send — Fix #3                                                       //
    // ================================================================== //

    private void sendRequest() {
        String raw = requestArea.getText().trim();
        if (raw.isBlank()) { statusLabel.setText("Request is empty."); return; }
        statusLabel.setText("Sending…");

        SwingWorker<HttpRequestResponse, Void> worker = new SwingWorker<>() {
            @Override
            protected HttpRequestResponse doInBackground() throws Exception {
                // Fix #3: buildRequest parsuje Host → HttpService poprawnie
                HttpRequest req = GwtRpcHttpUtil.buildRequest(raw);
                return api.http().sendRequest(req);
            }

            @Override
            protected void done() {
                try {
                    HttpRequestResponse rr = get();
                    HttpResponse resp = rr != null ? rr.response() : null;
                    if (resp != null) {
                        responseArea.setText(resp.toString());
                        responseArea.setCaretPosition(0);
                        statusLabel.setText("Status: " + resp.statusCode()
                            + "  |  Length: " + resp.body().length());
                        addHistory(rr);
                    } else {
                        responseArea.setText("(no response)");
                        statusLabel.setText("No response received.");
                    }
                } catch (Exception ex) {
                    statusLabel.setText("Error: " + ex.getMessage());
                    api.logging().logToError("Repeater error: " + ex);
                }
            }
        };
        worker.execute();
    }

    // ================================================================== //
    //  History                                                             //
    // ================================================================== //

    private void addHistory(HttpRequestResponse rr) {
        int idx = historyEntries.size();
        historyEntries.add(rr);
        HttpResponse resp = rr.response();
        historyTableModel.addRow(new Object[]{
            idx + 1,
            rr.request().method(),
            rr.request().httpService().host(),
            rr.request().path(),
            resp != null ? resp.statusCode() : "-",
            resp != null ? resp.body().length() : 0
        });
    }

    private void loadFromHistory() {
        int row = historyTable.getSelectedRow();
        if (row < 0 || row >= historyEntries.size()) return;
        HttpRequestResponse rr = historyEntries.get(row);
        requestArea.setText(rr.request().toString());
        requestArea.setCaretPosition(0);
        HttpResponse resp = rr.response();
        responseArea.setText(resp != null ? resp.toString() : "");
        responseArea.setCaretPosition(0);
        parseFields();
    }

    private void clearHistory() {
        historyEntries.clear();
        historyTableModel.setRowCount(0);
    }

    // ================================================================== //
    //  Helpers                                                             //
    // ================================================================== //

    private JTextArea mono(boolean editable) {
        JTextArea a = new JTextArea();
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setEditable(editable);
        return a;
    }

    public JComponent getUiComponent() { return mainPanel; }

    public void loadRequest(HttpRequestResponse rr) {
        SwingUtilities.invokeLater(() -> {
            requestArea.setText(rr.request().toString());
            requestArea.setCaretPosition(0);
            responseArea.setText(rr.response() != null ? rr.response().toString() : "");
            responseArea.setCaretPosition(0);
            parseFields();
        });
    }
}
