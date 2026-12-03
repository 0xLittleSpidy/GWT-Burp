package com.gwtrpc;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Główna zakładka Intrudera — lista aktywnych/zakończonych ataków.
 * Każdy atak otwiera osobne okno (GwtRpcAttackWindow).
 */
public class GwtRpcIntruderTab {

    private final MontoyaApi api;
    private final JPanel     mainPanel;

    private final DefaultTableModel attackTableModel;
    private final JTable            attackTable;

    private final Map<String, Integer> attackRowMap  = new ConcurrentHashMap<>();
    private final AtomicInteger        attackCounter = new AtomicInteger(0);
    private final List<GwtRpcAttackWindow> windows   = new ArrayList<>();

    public GwtRpcIntruderTab(MontoyaApi api) {
        this.api = api;

        // ===== Tabela ataków =====
        attackTableModel = new DefaultTableModel(
            new String[]{"Attack #", "Host", "Status", "Done", "Total"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        attackTable = new JTable(attackTableModel);
        attackTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        attackTable.getColumnModel().getColumn(0).setMaxWidth(70);
        attackTable.getColumnModel().getColumn(2).setMaxWidth(90);
        attackTable.getColumnModel().getColumn(3).setMaxWidth(60);
        attackTable.getColumnModel().getColumn(4).setMaxWidth(60);

        attackTable.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(java.awt.event.MouseEvent e) {
                if (e.getClickCount() == 2) focusAttackWindow();
            }
        });

        JButton clearBtn = new JButton("Clear finished");
        clearBtn.addActionListener(e -> clearFinished());

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        toolbar.add(clearBtn);
        toolbar.add(new JLabel("  Dwuklik na wierszu → przełącz do okna ataku"));

        // ===== Info panel =====
        JTextArea info = new JTextArea(
            "GWT-RPC Intruder — Sniper Mode\n\n" +
            "Użycie:\n" +
            "  1. Prześlij request z zakładki Proxy (przycisk 'Send to Intruder')\n" +
            "     lub prawym klikiem w Burp Proxy History → 'Send to GWT-RPC Intruder'.\n\n" +
            "  2. Każdy request otwiera NOWE okno ataku — możesz prowadzić wiele ataków równocześnie.\n\n" +
            "  3. W oknie ataku:\n" +
            "     • kliknij 'Parse GWT-RPC Fields' aby rozdzielić body na pola (split po '|')\n" +
            "     • zaznacz jedno lub więcej pól (Ctrl+klik) i kliknij 'Mark §Payload§'\n" +
            "     • wklej payloady (lub załaduj plik)\n" +
            "     • kliknij '▶ Start Attack'\n\n" +
            "Aktywne ataki:"
        );
        info.setEditable(false);
        info.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
        info.setBorder(BorderFactory.createEmptyBorder(8, 8, 4, 8));

        // ===== Layout =====
        JPanel bottomPanel = new JPanel(new BorderLayout());
        bottomPanel.add(toolbar,                       BorderLayout.NORTH);
        bottomPanel.add(new JScrollPane(attackTable),  BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, info, bottomPanel);
        split.setResizeWeight(0.3);

        mainPanel = new JPanel(new BorderLayout());
        mainPanel.add(split, BorderLayout.CENTER);
    }

    // ================================================================== //
    //  Public: otwórz nowe okno ataku                                      //
    // ================================================================== //

    public void loadRequest(HttpRequestResponse rr) {
        SwingUtilities.invokeLater(() -> {
            String id   = String.valueOf(attackCounter.incrementAndGet());
            String host = rr.request().httpService().host();

            int row = attackTableModel.getRowCount();
            attackTableModel.addRow(new Object[]{id, host, "Idle", "-", "-"});
            attackRowMap.put(id, row);

            GwtRpcAttackWindow window = new GwtRpcAttackWindow(
                api, rr, id,
                status -> SwingUtilities.invokeLater(() -> updateAttackRow(status))
            );
            windows.add(window);
            window.setVisible(true);
        });
    }

    // ================================================================== //
    //  Callback z okna ataku                                               //
    // ================================================================== //

    private void updateAttackRow(GwtRpcAttackWindow.AttackStatus status) {
        Integer row = attackRowMap.get(status.id());
        if (row == null || row >= attackTableModel.getRowCount()) return;
        attackTableModel.setValueAt(status.state(), row, 2);
        attackTableModel.setValueAt(status.done()  >= 0 ? status.done()  : "-", row, 3);
        attackTableModel.setValueAt(status.total() >= 0 ? status.total() : "-", row, 4);
    }

    // ================================================================== //
    //  UI helpers                                                           //
    // ================================================================== //

    private void focusAttackWindow() {
        int row = attackTable.getSelectedRow();
        if (row < 0 || row >= windows.size()) return;
        GwtRpcAttackWindow w = windows.get(row);
        w.setVisible(true);
        w.toFront();
        w.requestFocus();
    }

    private void clearFinished() {
        for (int i = attackTableModel.getRowCount() - 1; i >= 0; i--) {
            String state = (String) attackTableModel.getValueAt(i, 2);
            if ("Done".equals(state) || "Stopped".equals(state) || "Closed".equals(state)) {
                attackTableModel.removeRow(i);
                windows.remove(i);
            }
        }
        attackRowMap.clear();
        for (int i = 0; i < attackTableModel.getRowCount(); i++) {
            String id = (String) attackTableModel.getValueAt(i, 0);
            attackRowMap.put(id, i);
        }
    }

    public JComponent getUiComponent() { return mainPanel; }
}
