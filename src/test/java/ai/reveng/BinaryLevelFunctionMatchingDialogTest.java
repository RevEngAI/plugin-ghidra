package ai.reveng;

import ai.reveng.toolkit.ghidra.binarysimilarity.ui.functionmatching.BinaryLevelFunctionMatchingDialog;
import ai.reveng.toolkit.ghidra.plugins.BinarySimilarityPlugin;
import docking.DockingWindowManager;
import ghidra.program.model.data.Undefined;
import ghidra.util.task.TaskMonitor;
import org.junit.Test;

import javax.swing.*;
import java.util.List;

import static org.junit.Assert.assertEquals;

public class BinaryLevelFunctionMatchingDialogTest extends RevEngMockableHeadedIntegrationTest {

    @Test
    public void testResultsAreReadFromTheRunThatWasStarted() throws Exception {
        var tool = env.getTool();
        var mockApi = new FunctionLevelFunctionMatchingDialogTest.OtherRunIsLatestMockApi();
        var service = addMockedService(tool, mockApi);
        env.addPlugin(BinarySimilarityPlugin.class);

        var builder = newX64Program("test_binary");
        builder.createEmptyFunction("test_function", "0x1000", 50, Undefined.getUndefinedDataType(4));
        var analysedProgram = service.analyse(builder.getProgram(), null, TaskMonitor.DUMMY);
        env.showTool(analysedProgram.program());
        waitForSwing();

        var basicInfo = service.getBasicDetailsForAnalysis(analysedProgram.analysisID());
        var dialog = runSwing(() -> new BinaryLevelFunctionMatchingDialog(tool, analysedProgram, basicInfo));
        runSwing(() -> DockingWindowManager.showDialog(null, dialog), false);
        var foundDialog = waitForDialogComponent(BinaryLevelFunctionMatchingDialog.class);

        pressButton(findButtonByText(foundDialog.getComponent(), "Match Functions"));
        JTable resultsTable = (JTable) getInstanceField("resultsTable", foundDialog);
        awaitCondition(() -> runSwing(() -> getInstanceField("matchingThread", foundDialog) == null
                        && resultsTable.getRowCount() > 0),
                "Function matching should finish with results");

        assertEquals("similar_function", runSwing(() -> resultsTable.getValueAt(0, 2)));
        assertEquals(List.of(), mockApi.readsOfOtherRuns);

        close(foundDialog);
        waitForSwing();
    }
}
