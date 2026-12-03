package com.gwtrpc;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.*;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

public class GwtRpcAttackWindow extends JFrame {

    private final MontoyaApi api;
    private final Consumer<AttackStatus> statusCallback;
    private final String attackId;

    // --- Request ---
    private final JTextArea         requestArea;
    private final DefaultTableModel fieldTableModel;
    private final JTable            fieldTable;
    private final Set<Integer>      markedFields      = new LinkedHashSet<>();
    private final MarkedRowRenderer markedRowRenderer = new MarkedRowRenderer();

    // --- Payloads ---
    private final JTextArea payloadArea;

    // --- Grep strings ---
    private final JTextArea grepArea;

    // --- Results ---
    private DefaultTableModel       resultTableModel;
    private final JTable            resultTable;
    private final JTextArea         resultResponseArea;
    private final List<String>      resultResponses = new ArrayList<>();

    // Static column count (before grep columns)
    private static final int STATIC_COLS = 6; // #, Field#, Payload, Status, Length, Error
    private List<String> activeGrepStrings = new ArrayList<>();

    // --- State ---
    private volatile boolean running = false;
    private ExecutorService  executor;
    private final JButton    startBtn;
    private final JButton    stopBtn;
    private final JProgressBar progressBar;
    private final JLabel     statusLabel;

    public GwtRpcAttackWindow(MontoyaApi api,
                               HttpRequestResponse rr,
                               String attackId,
                               Consumer<AttackStatus> statusCallback) {
        super("GWT-RPC Intruder — Attack [" + attackId + "]");
        this.api            = api;
        this.attackId       = attackId;
        this.statusCallback = statusCallback;

        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        setSize(1300, 780);
        setLocationByPlatform(true);

        addWindowListener(new WindowAdapter() {
            @Override public void windowClosing(WindowEvent e) {
                stopAttack();
                statusCallback.accept(new AttackStatus(attackId, "Closed", -1, -1));
            }
        });

        // ===== Request =====
        requestArea = mono(true);
        JScrollPane requestScroll = new JScrollPane(requestArea);
        requestScroll.setBorder(BorderFactory.createTitledBorder("Request (editable)"));

        JButton parseBtn = new JButton("Parse GWT-RPC Fields");
        parseBtn.addActionListener(e -> parseFields());

        JPanel requestPanel = new JPanel(new BorderLayout());
        requestPanel.add(requestScroll, BorderLayout.CENTER);
        JPanel rBtns = new JPanel(new FlowLayout(FlowLayout.LEFT));
        rBtns.add(parseBtn);
        requestPanel.add(rBtns, BorderLayout.SOUTH);

        // ===== Field table =====
        fieldTableModel = new DefaultTableModel(new String[]{"#", "Value"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        fieldTable = new JTable(fieldTableModel);
        fieldTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        fieldTable.getColumnModel().getColumn(0).setMaxWidth(40);
        fieldTable.getColumnModel().getColumn(0).setCellRenderer(markedRowRenderer);
        fieldTable.getColumnModel().getColumn(1).setCellRenderer(markedRowRenderer);

        JButton markBtn   = new JButton("Mark §Payload§");
        JButton unmarkBtn = new JButton("Unmark");
        JButton clearMark = new JButton("Clear all");
        markBtn.addActionListener(e   -> markSelected());
        unmarkBtn.addActionListener(e -> unmarkSelected());
        clearMark.addActionListener(e -> clearAllMarks());

        JPanel fBtns = new JPanel(new FlowLayout(FlowLayout.LEFT));
        fBtns.add(markBtn); fBtns.add(unmarkBtn); fBtns.add(clearMark);

        JPanel fieldsPanel = new JPanel(new BorderLayout());
        JScrollPane fieldScroll = new JScrollPane(fieldTable);
        fieldScroll.setBorder(BorderFactory.createTitledBorder("GWT-RPC Fields"));
        fieldsPanel.add(fieldScroll, BorderLayout.CENTER);
        fieldsPanel.add(fBtns,       BorderLayout.SOUTH);

        // ===== Payloads =====
        payloadArea = mono(true);
        JButton loadPayloadFile = new JButton("Load from file…");
        loadPayloadFile.addActionListener(e -> loadFromFile(payloadArea));

        JPanel payloadPanel = new JPanel(new BorderLayout());
        JScrollPane payloadScroll = new JScrollPane(payloadArea);
        payloadScroll.setBorder(BorderFactory.createTitledBorder("Payloads (one per line)"));
        payloadPanel.add(payloadScroll, BorderLayout.CENTER);
        JPanel pBtns = new JPanel(new FlowLayout(FlowLayout.LEFT));
        pBtns.add(loadPayloadFile);
        payloadPanel.add(pBtns, BorderLayout.SOUTH);

        // ===== Grep strings =====
        grepArea = mono(true);
        grepArea.setToolTipText("Grep strings — one per line. Each gets its own column in Results.");
        JButton loadGrepFile = new JButton("Load from file…");
        loadGrepFile.addActionListener(e -> loadFromFile(grepArea));

        JPanel grepPanel = new JPanel(new BorderLayout());
        JScrollPane grepScroll = new JScrollPane(grepArea);
        grepScroll.setBorder(BorderFactory.createTitledBorder("Grep — Match Responses (one per line)"));
        grepPanel.add(grepScroll, BorderLayout.CENTER);
        JPanel gBtns = new JPanel(new FlowLayout(FlowLayout.LEFT));
        gBtns.add(loadGrepFile);
        grepPanel.add(gBtns, BorderLayout.SOUTH);

        // ===== Top section: request | fields | payloads | grep =====
        JSplitPane leftSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, requestPanel, fieldsPanel);
        leftSplit.setResizeWeight(0.45);
        JSplitPane midSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftSplit, payloadPanel);
        midSplit.setResizeWeight(0.65);
        JSplitPane topSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, midSplit, grepPanel);
        topSplit.setResizeWeight(0.75);
        topSplit.setPreferredSize(new Dimension(0, 320));

        // ===== Results table (columns built dynamically at attack start) =====
        resultTableModel = buildResultModel(new ArrayList<>());
        resultTable = new JTable(resultTableModel);
        resultTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        resultTable.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);

        resultResponseArea = mono(false);
        resultTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showResultDetail();
        });

        JSplitPane resultSplit = new JSplitPane(
            JSplitPane.HORIZONTAL_SPLIT,
            new JScrollPane(resultTable),
            new JScrollPane(resultResponseArea));
        resultSplit.setResizeWeight(0.55);
        resultSplit.setBorder(BorderFactory.createTitledBorder("Results"));

        // ===== Control bar =====
        startBtn    = new JButton("▶ Start Attack");
        stopBtn     = new JButton("■ Stop");
        progressBar = new JProgressBar(0, 100);
        statusLabel = new JLabel("Idle — Attack ID: " + attackId);
        stopBtn.setEnabled(false);

        startBtn.addActionListener(e -> startAttack());
        stopBtn.addActionListener(e  -> stopAttack());

        JButton clearResultsBtn = new JButton("Clear Results");
        clearResultsBtn.addActionListener(e -> resetResults(activeGrepStrings));

        JPanel controlBar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        controlBar.add(startBtn);
        controlBar.add(stopBtn);
        controlBar.add(clearResultsBtn);
        controlBar.add(progressBar);
        controlBar.add(statusLabel);

        // ===== Main layout =====
        JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, topSplit, resultSplit);
        mainSplit.setResizeWeight(0.38);

        JPanel content = new JPanel(new BorderLayout());
        content.add(controlBar, BorderLayout.NORTH);
        content.add(mainSplit,  BorderLayout.CENTER);
        setContentPane(content);

        if (rr != null) {
            requestArea.setText(rr.request().toString());
            requestArea.setCaretPosition(0);
            parseFields();
        }
    }

    // ================================================================== //
    //  Result model builder — static cols + one col per grep string        //
    // ================================================================== //

    private DefaultTableModel buildResultModel(List<String> grepStrings) {
        List<String> cols = new ArrayList<>(
            Arrays.asList("#", "Field#", "Payload", "Status", "Length", "Error"));
        for (String g : grepStrings) {
            // Truncate long grep strings for column header
            cols.add(g.length() > 18 ? g.substring(0, 15) + "…" : g);
        }
        DefaultTableModel m = new DefaultTableModel(cols.toArray(new String[0]), 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        return m;
    }

    private void resetResults(List<String> grepStrings) {
        activeGrepStrings = new ArrayList<>(grepStrings);
        resultTableModel  = buildResultModel(grepStrings);
        resultTable.setModel(resultTableModel);

        // Re-apply sorter
        TableRowSorter<DefaultTableModel> sorter = new TableRowSorter<>(resultTableModel);
        resultTable.setRowSorter(sorter);

        // Column widths
        applyColumnWidths(grepStrings.size());

        // Re-apply grep renderer to grep columns
        GrepCellRenderer grepRenderer = new GrepCellRenderer();
        for (int i = STATIC_COLS; i < resultTableModel.getColumnCount(); i++) {
            resultTable.getColumnModel().getColumn(i).setCellRenderer(grepRenderer);
            resultTable.getColumnModel().getColumn(i).setPreferredWidth(80);
        }

        resultResponses.clear();
        resultResponseArea.setText("");
    }

    private void applyColumnWidths(int grepCount) {
        int cols = resultTable.getColumnCount();
        if (cols < STATIC_COLS) return;
        resultTable.getColumnModel().getColumn(0).setPreferredWidth(40);  // #
        resultTable.getColumnModel().getColumn(1).setPreferredWidth(55);  // Field#
        resultTable.getColumnModel().getColumn(2).setPreferredWidth(220); // Payload
        resultTable.getColumnModel().getColumn(3).setPreferredWidth(60);  // Status
        resultTable.getColumnModel().getColumn(4).setPreferredWidth(65);  // Length
        resultTable.getColumnModel().getColumn(5).setPreferredWidth(160); // Error
        for (int i = STATIC_COLS; i < cols; i++) {
            resultTable.getColumnModel().getColumn(i).setPreferredWidth(80);
        }
    }

    // ================================================================== //
    //  Parse / Mark                                                        //
    // ================================================================== //

    private void parseFields() {
        String body = GwtRpcHttpUtil.extractBody(requestArea.getText().trim());
        fieldTableModel.setRowCount(0);
        markedFields.clear();
        List<String> tokens = GwtRpcHttpUtil.splitGwt(body);
        for (int i = 0; i < tokens.size(); i++) {
            fieldTableModel.addRow(new Object[]{i, tokens.get(i)});
        }
        markedRowRenderer.setMarked(markedFields);
        fieldTable.repaint();
        statusLabel.setText("Parsed " + tokens.size() + " fields.");
    }

    private void markSelected() {
        for (int r : fieldTable.getSelectedRows()) markedFields.add(r);
        markedRowRenderer.setMarked(markedFields);
        fieldTable.repaint();
        statusLabel.setText("Marked: " + markedFields);
    }

    private void unmarkSelected() {
        for (int r : fieldTable.getSelectedRows()) markedFields.remove(r);
        markedRowRenderer.setMarked(markedFields);
        fieldTable.repaint();
        statusLabel.setText("Marked: " + markedFields);
    }

    private void clearAllMarks() {
        markedFields.clear();
        markedRowRenderer.setMarked(markedFields);
        fieldTable.repaint();
        statusLabel.setText("All marks cleared.");
    }

    // ================================================================== //
    //  Attack                                                              //
    // ================================================================== //

    private void startAttack() {
        if (running) return;
        if (markedFields.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Zaznacz co najmniej jedno pole jako §Payload§.");
            return;
        }
        List<String> payloadList = new ArrayList<>();
        for (String p : payloadArea.getText().split("\\n", -1)) {
            if (!p.isBlank()) payloadList.add(p.trim());
        }
        if (payloadList.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Brak payloadów.");
            return;
        }
        String rawRequest = requestArea.getText().trim();
        if (rawRequest.isBlank()) {
            JOptionPane.showMessageDialog(this, "Request jest pusty.");
            return;
        }

        // Parse grep strings
        List<String> grepList = new ArrayList<>();
        for (String g : grepArea.getText().split("\\n", -1)) {
            if (!g.isBlank()) grepList.add(g.trim());
        }

        running = true;
        resetResults(grepList); // rebuild table with grep columns
        startBtn.setEnabled(false);
        stopBtn.setEnabled(true);

        List<Integer> fieldsList = new ArrayList<>(markedFields);
        int total = fieldsList.size() * payloadList.size();
        progressBar.setMaximum(total);
        progressBar.setValue(0);
        statusLabel.setText("Running… 0/" + total);
        statusCallback.accept(new AttackStatus(attackId, "Running", 0, total));

        executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "gwt-intruder-" + attackId);
            t.setDaemon(true);
            return t;
        });
        executor.submit(() -> runSniper(rawRequest, fieldsList, payloadList, grepList, total));
    }

    private void runSniper(String rawRequest,
                           List<Integer> fields,
                           List<String>  payloads,
                           List<String>  grepStrings,
                           int           total) {
        String origBody = GwtRpcHttpUtil.extractBody(rawRequest);
        List<String> origTokens = GwtRpcHttpUtil.splitGwt(origBody);
        int counter = 0;

        for (int fieldIdx : fields) {
            for (String payload : payloads) {
                if (!running) break;

                List<String> tokens = new ArrayList<>(origTokens);
                if (fieldIdx < tokens.size()) tokens.set(fieldIdx, payload);
                String newRaw = GwtRpcHttpUtil.rebuildRequest(rawRequest, tokens);

                int    status   = -1;
                int    length   = 0;
                String error    = "";
                String respText = "";

                try {
                    HttpRequest req = GwtRpcHttpUtil.buildRequest(newRaw);
                    HttpRequestResponse rr = api.http().sendRequest(req);
                    HttpResponse resp = rr.response();
                    if (resp != null) {
                        status   = resp.statusCode();
                        length   = resp.body().length();
                        respText = resp.toString();
                    } else {
                        error = "no response";
                    }
                } catch (Exception ex) {
                    error = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
                    api.logging().logToError("[Attack " + attackId + "] " + ex);
                }

                // Evaluate each grep string against response
                final String[] grepResults = new String[grepStrings.size()];
                for (int g = 0; g < grepStrings.size(); g++) {
                    if (respText.isEmpty()) {
                        grepResults[g] = "✗";
                    } else {
                        int count = countOccurrences(respText, grepStrings.get(g));
                        grepResults[g] = count > 0 ? "✓ (" + count + ")" : "✗";
                    }
                }

                final int    fs = status;
                final int    fl = length;
                final String fe = error;
                final String fr = respText;
                final String fp = payload;
                final int    fi = fieldIdx;
                final int    fc = ++counter;

                SwingUtilities.invokeLater(() -> {
                    // Build row: static cols + grep cols
                    Object[] row = new Object[STATIC_COLS + grepStrings.size()];
                    row[0] = fc;
                    row[1] = fi;
                    row[2] = fp;
                    row[3] = fs;
                    row[4] = fl;
                    row[5] = fe;
                    for (int g = 0; g < grepResults.length; g++) {
                        row[STATIC_COLS + g] = grepResults[g];
                    }
                    resultTableModel.addRow(row);
                    resultResponses.add(fr);
                    progressBar.setValue(fc);
                    statusLabel.setText("Request " + fc + "/" + total);
                    statusCallback.accept(new AttackStatus(attackId, "Running", fc, total));
                });

                try { Thread.sleep(80); } catch (InterruptedException ignored) { break; }
            }
        }

        SwingUtilities.invokeLater(() -> {
            running = false;
            startBtn.setEnabled(true);
            stopBtn.setEnabled(false);
            int done = resultTableModel.getRowCount();
            statusLabel.setText("Done. " + done + " requests sent.");
            statusCallback.accept(new AttackStatus(attackId, "Done", done, done));
        });
    }

    private void stopAttack() {
        running = false;
        if (executor != null) executor.shutdownNow();
        startBtn.setEnabled(true);
        stopBtn.setEnabled(false);
        statusLabel.setText("Stopped.");
        statusCallback.accept(new AttackStatus(attackId, "Stopped", -1, -1));
    }

    private void showResultDetail() {
        int viewRow = resultTable.getSelectedRow();
        if (viewRow < 0) { resultResponseArea.setText(""); return; }
        int modelRow = resultTable.convertRowIndexToModel(viewRow);
        if (modelRow < 0 || modelRow >= resultResponses.size()) { resultResponseArea.setText(""); return; }
        resultResponseArea.setText(resultResponses.get(modelRow));
        resultResponseArea.setCaretPosition(0);
    }

    private void loadFromFile(JTextArea target) {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                String content = new String(
                    java.nio.file.Files.readAllBytes(chooser.getSelectedFile().toPath()));
                target.setText(content);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Error: " + ex.getMessage());
            }
        }
    }

    private JTextArea mono(boolean editable) {
        JTextArea a = new JTextArea();
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setEditable(editable);
        return a;
    }

    // ================================================================== //
    //  Grep helper                                                         //
    // ================================================================== //

    private static int countOccurrences(String text, String pattern) {
        if (pattern.isEmpty()) return 0;
        int count = 0, idx = 0;
        while ((idx = text.indexOf(pattern, idx)) >= 0) {
            count++;
            idx += pattern.length();
        }
        return count;
    }

    // ================================================================== //
    //  Attack status record                                                //
    // ================================================================== //

    public record AttackStatus(String id, String state, int done, int total) {}

    // ================================================================== //
    //  Grep column renderer — ✓ green / ✗ red                             //
    // ================================================================== //

    private static class GrepCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(
                JTable table, Object value, boolean isSelected,
                boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(
                table, value, isSelected, hasFocus, row, column);
            setHorizontalAlignment(CENTER);
            if (!isSelected) {
                String v = value != null ? value.toString() : "";
                if (v.startsWith("✓")) {
                    c.setBackground(new Color(200, 240, 200));
                    c.setForeground(new Color(0, 100, 0));
                } else if (v.startsWith("✗")) {
                    c.setBackground(new Color(255, 210, 210));
                    c.setForeground(new Color(150, 0, 0));
                } else {
                    c.setBackground(table.getBackground());
                    c.setForeground(table.getForeground());
                }
            }
            return c;
        }
    }

    // ================================================================== //
    //  Marked-row renderer                                                 //
    // ================================================================== //

    private static class MarkedRowRenderer extends DefaultTableCellRenderer {
        private Set<Integer> marked = new HashSet<>();
        public void setMarked(Set<Integer> m) { this.marked = new HashSet<>(m); }

        @Override
        public Component getTableCellRendererComponent(
                JTable table, Object value, boolean isSelected,
                boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(
                table, value, isSelected, hasFocus, row, column);
            if (!isSelected) {
                c.setBackground(marked.contains(row)
                    ? new Color(255, 220, 100)
                    : table.getBackground());
                c.setForeground(table.getForeground());
            }
            return c;
        }
    }
}
