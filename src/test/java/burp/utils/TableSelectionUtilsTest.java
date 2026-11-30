package burp.utils;

import org.junit.Test;

import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;

public class TableSelectionUtilsTest {
    @Test
    public void rowSelectionListenerReceivesSelectedModelRow() throws Exception {
        DefaultTableModel model = new DefaultTableModel(2, 1);
        JTable table = new JTable(model);
        AtomicInteger selectedRow = new AtomicInteger(-1);
        TableSelectionUtils.bindRowSelection(table, selectedRow::set);

        SwingUtilities.invokeAndWait(() -> table.setRowSelectionInterval(1, 1));

        assertEquals(1, selectedRow.get());
    }

    @Test
    public void clearingSelectionReportsMinusOne() throws Exception {
        DefaultTableModel model = new DefaultTableModel(1, 1);
        JTable table = new JTable(model);
        AtomicInteger selectedRow = new AtomicInteger(-1);
        TableSelectionUtils.bindRowSelection(table, selectedRow::set);

        SwingUtilities.invokeAndWait(() -> {
            table.setRowSelectionInterval(0, 0);
            table.clearSelection();
        });

        assertEquals(-1, selectedRow.get());
    }
}
