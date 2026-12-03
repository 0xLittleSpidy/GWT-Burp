package com.gwtrpc;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.event.*;
import java.util.ArrayList;
import java.util.List;

public class GwtRpcProxyTab implements HttpHandler {

    private final MontoyaApi api;
    private final JPanel     mainPanel;
    private final JTable     table;
    private final DefaultTableModel tableModel;
    private final JTextArea  requestArea;
    private final JTextArea  responseArea;

    private final List<HttpRequestResponse> entries = new ArrayList<>();

    private GwtRpcIntruderTab intruderTab;
    private GwtRpcRepeaterTab repeaterTab;

    private static final String[] COLUMNS = {"#", "Method", "Host", "URL", "Status", "Length"};

    public GwtRpcProxyTab(MontoyaApi api) {
        this.api = api;

        tableModel = new DefaultTableModel(COLUMNS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        table = new JTable(tableModel);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getColumnModel().getColumn(0).setMaxWidth(50);
        table.getColumnModel().getColumn(1).setMaxWidth(70);

        requestArea  = monospaced(false);
        responseArea = monospaced(false);

        JSplitPane detailSplit = new JSplitPane(
            JSplitPane.HORIZONTAL_SPLIT,
            titledScroll("Request", requestArea),
            titledScroll("Response", responseArea));
        detailSplit.setResizeWeight(0.5);

        JSplitPane mainSplit = new JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            new JScrollPane(table),
            detailSplit);
        mainSplit.setResizeWeight(0.4);

        JButton clearBtn        = new JButton("Clear");
        JButton sendIntruderBtn = new JButton("Send to Intruder");
        JButton sendRepeaterBtn = new JButton("Send to Repeater");

        clearBtn.addActionListener(e -> clearHistory());
        sendIntruderBtn.addActionListener(e -> sendSelected(true));
        sendRepeaterBtn.addActionListener(e -> sendSelected(false));

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        toolbar.add(clearBtn);
        toolbar.add(sendIntruderBtn);
        toolbar.add(sendRepeaterBtn);

        mainPanel = new JPanel(new BorderLayout());
        mainPanel.add(toolbar,   BorderLayout.NORTH);
        mainPanel.add(mainSplit, BorderLayout.CENTER);

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showSelected();
        });
        table.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) sendSelected(false);
            }
        });
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
        return RequestToBeSentAction.continueWith(req);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
        HttpRequest req = resp.initiatingRequest();
        String ct = req.headerValue("Content-Type");
        if (ct != null && ct.contains("x-gwt-rpc")) {
            addEntry(HttpRequestResponse.httpRequestResponse(req, resp));
        }
        return ResponseReceivedAction.continueWith(resp);
    }

    private void addEntry(HttpRequestResponse rr) {
        SwingUtilities.invokeLater(() -> {
            int idx = entries.size();
            entries.add(rr);
            HttpResponse resp = rr.response();
            tableModel.addRow(new Object[]{
                idx + 1,
                rr.request().method(),
                rr.request().httpService().host(),
                rr.request().path(),
                resp != null ? resp.statusCode() : "-",
                resp != null ? resp.body().length() : 0
            });
        });
    }

    private void showSelected() {
        int row = table.getSelectedRow();
        if (row < 0 || row >= entries.size()) return;
        HttpRequestResponse rr = entries.get(row);
        requestArea.setText(rr.request().toString());
        requestArea.setCaretPosition(0);
        HttpResponse resp = rr.response();
        responseArea.setText(resp != null ? resp.toString() : "");
        responseArea.setCaretPosition(0);
    }

    private void sendSelected(boolean toIntruder) {
        int row = table.getSelectedRow();
        if (row < 0 || row >= entries.size()) return;
        HttpRequestResponse rr = entries.get(row);
        if (toIntruder && intruderTab != null) intruderTab.loadRequest(rr);
        else if (!toIntruder && repeaterTab != null) repeaterTab.loadRequest(rr);
    }

    private void clearHistory() {
        entries.clear();
        tableModel.setRowCount(0);
        requestArea.setText("");
        responseArea.setText("");
    }

    private JTextArea monospaced(boolean editable) {
        JTextArea a = new JTextArea();
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setEditable(editable);
        return a;
    }

    private JScrollPane titledScroll(String title, JTextArea area) {
        JScrollPane sp = new JScrollPane(area);
        sp.setBorder(BorderFactory.createTitledBorder(title));
        return sp;
    }

    public JComponent getUiComponent()              { return mainPanel; }
    public void setIntruderTab(GwtRpcIntruderTab t) { this.intruderTab = t; }
    public void setRepeaterTab(GwtRpcRepeaterTab t) { this.repeaterTab = t; }
}
