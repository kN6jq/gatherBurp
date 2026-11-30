package burp.utils;

import javax.swing.JTable;
import javax.swing.SwingUtilities;
import java.util.function.Consumer;

/** 表格行选择工具：把标准选择模型事件转为行号回调。 */
public final class TableSelectionUtils {
    private TableSelectionUtils() {
    }

    public static void bindRowSelection(JTable table, Consumer<Integer> onRowSelected) {
        table.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting()) {
                int row = table.getSelectedRow();
                Runnable update = () -> onRowSelected.accept(row);
                if (SwingUtilities.isEventDispatchThread()) {
                    update.run();
                } else {
                    SwingUtilities.invokeLater(update);
                }
            }
        });
    }
}
