package burp.ui;

import burp.IHttpRequestResponse;
import burp.IMessageEditor;
import burp.utils.TableSelectionUtils;

import javax.swing.*;
import javax.swing.table.TableColumnModel;
import javax.swing.table.TableModel;
import java.util.List;

/** Fastjson 结果表格：选中行时把该条目的请求/响应加载进消息编辑器并记录当前展示项（EDT）。 */
public class FastjsonTable extends JTable {
    private final IMessageEditor requestEditor;
    private final IMessageEditor responseEditor;

    public FastjsonTable(TableModel tableModel, IMessageEditor requestEditor, IMessageEditor responseEditor) {
        super(tableModel);
        this.requestEditor = requestEditor;
        this.responseEditor = responseEditor;
        TableColumnModel columnModel = getColumnModel();
        columnModel.getColumn(0).setMaxWidth(50);
        columnModel.getColumn(5).setMaxWidth(250);
        TableSelectionUtils.bindRowSelection(this, this::showEntry);
    }

    private void showEntry(int row) {
        if (row < 0 || row >= getRowCount()) {
            return;
        }
        int modelRow = getRowSorter() == null ? row : convertRowIndexToModel(row);
        List<FastjsonEntry> entries = FastjsonUI.getFastjsonlog();
        FastjsonEntry entry;
        synchronized (entries) {
            if (modelRow < 0 || modelRow >= entries.size()) {
                return;
            }
            entry = entries.get(modelRow);
        }
        IHttpRequestResponse message = entry.requestResponse;
        if (message == null) {
            return;
        }
        FastjsonUI.setCurrentlyDisplayedItem(message);
        if (requestEditor != null) {
            requestEditor.setMessage(message.getRequest(), true);
        }
        if (responseEditor != null) {
            responseEditor.setMessage(message.getResponse() == null ? new byte[0] : message.getResponse(), false);
        }
    }
}
