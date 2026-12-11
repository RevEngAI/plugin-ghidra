package ai.reveng;

import ai.reveng.model.AnalysisRecordBody;
import ai.reveng.toolkit.ghidra.binarysimilarity.ui.functionmatching.BinaryLevelFunctionMatchingDialog;
import ai.reveng.toolkit.ghidra.binarysimilarity.ui.recentanalyses.RecentAnalysisDialog;
import ai.reveng.toolkit.ghidra.core.services.api.GhidraRevengService;
import ai.reveng.toolkit.ghidra.core.services.api.TypedApiInterface;
import ai.reveng.toolkit.ghidra.core.services.api.types.ApiInfo;
import ai.reveng.toolkit.ghidra.plugins.AnalysisManagementPlugin;
import ai.reveng.toolkit.ghidra.plugins.BinarySimilarityPlugin;
import docking.DefaultActionContext;
import docking.widgets.table.threaded.ThreadedTableModel;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.importer.AutoImporter;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.mgr.ServiceManager;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.table.GhidraFilterTable;
import ghidra.util.task.TaskMonitor;
import org.junit.Test;

import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.time.Duration;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.stream.IntStream;
import java.util.function.BooleanSupplier;

import static org.junit.Assert.*;

public class FunctionMatchingE2ETest extends RevEngMockableHeadedIntegrationTest {
    private static final File FDUPES = new File("src/test/resources/fdupes");
    private static final Duration ANALYSIS_LOAD_TIMEOUT = Duration.ofMinutes(5);
    private static final Duration MATCHING_TIMEOUT = Duration.ofMinutes(15);
    private static final Duration RENAME_TIMEOUT = Duration.ofSeconds(30);
    private static final int ADDRESS_COLUMN = 0;
    private static final int MATCHED_FUNCTION_COLUMN = 2;
    private static final long STEP_DELAY_MS = Long.parseLong(System.getenv().getOrDefault("REVENG_E2E_STEP_DELAY_MS", "0"));

    @Test
    public void attachToExistingAnalysisAndMatchFunctions() throws Exception {
        var tool = env.getTool();
        var service = addLiveService(tool);
        env.addPlugin(AnalysisManagementPlugin.class);
        env.addPlugin(BinarySimilarityPlugin.class);

        var program = importAndAnalyse(FDUPES);
        env.showTool(program);
        waitForSwing();
        pause();

        performAction(getAction(tool, "Attach to existing"), new DefaultActionContext(), false);
        var recentAnalyses = awaitDialog(RecentAnalysisDialog.class);
        @SuppressWarnings("unchecked")
        var analyses = (ThreadedTableModel<AnalysisRecordBody, ?>)
                getInstanceField("recentAnalysesTableModel", recentAnalyses);
        waitForTableModel(analyses);
        var owned = runSwing(() -> analyses.getModelData().stream()
                .filter(analysis -> Boolean.TRUE.equals(analysis.getIsOwner()))
                .max(Comparator.comparing(AnalysisRecordBody::getCreation)));
        assertTrue("The account owns no complete analysis of fdupes to attach to", owned.isPresent());
        @SuppressWarnings("unchecked")
        var analysesTable = ((GhidraFilterTable<AnalysisRecordBody>)
                getInstanceField("recentAnalysesTable", recentAnalyses)).getTable();
        int ownedRow = runSwing(() -> analyses.getRowIndex(owned.get()));
        runSwing(() -> analysesTable.setRowSelectionInterval(ownedRow, ownedRow));
        pause();
        pressButton(findButtonByText(recentAnalyses.getComponent(), "Pick selected"));

        await(() -> service.getAnalysedProgram(program).isPresent(), ANALYSIS_LOAD_TIMEOUT,
                "Analysis results did not load into the program");
        pause();

        performAction(getAction(tool, "Function Matching"), new DefaultActionContext(), false);
        var matching = awaitDialog(BinaryLevelFunctionMatchingDialog.class);
        setToggleButtonSelected((JCheckBox) getInstanceField("debugSymbolsCheckBox", matching), true);
        var matchButton = (JButton) getInstanceField("matchButton", matching);
        pause();
        pressButton(matchButton);
        await(() -> runSwing(() -> getInstanceField("matchingThread", matching) == null), MATCHING_TIMEOUT,
                "Function matching did not finish");

        var errorArea = (JTextArea) getInstanceField("errorArea", matching);
        var errorPane = (JScrollPane) getInstanceField("errorScrollPane", matching);
        assertNull(errorArea.getText(), runSwing(errorPane::getParent));
        var results = (JTable) getInstanceField("resultsTable", matching);
        assertTrue("Function matching returned no results", runSwing(results::getRowCount) > 0);
        var matchedNames = runSwing(() -> IntStream.range(0, results.getRowCount())
                .mapToObj(row -> matchedName(results, row)).toList());
        assertEquals(List.of(), matchedNames.stream().filter(name -> name.startsWith("FUN_")).toList());
        pause();

        int row = runSwing(() -> IntStream.range(0, results.getRowCount())
                .filter(r -> isRenameable(functionAt(program, results, r), matchedName(results, r)))
                .findFirst().orElse(-1));
        assertTrue("No matched function can be renamed", row >= 0);
        var renamed = runSwing(() -> functionAt(program, results, row));
        var newName = runSwing(() -> matchedName(results, row));
        var analysed = service.getAnalysedProgram(program).orElseThrow();
        var functionID = analysed.getIDForFunction(renamed).orElseThrow().functionID();
        var originalNamespace = renamed.getParentNamespace();
        var originalPortalName = portalName(service, analysed, functionID);
        runSwing(() -> results.setRowSelectionInterval(row, row));
        pause();
        pressButton(findButtonByText(matching.getComponent(), "Transfer Selected \u25BE"));
        var transferName = waitForValue(() -> showingMenuItem("Name"));
        pause();
        runSwing(transferName::doClick, false);
        try {
            await(() -> newName.equals(renamed.getName()), RENAME_TIMEOUT,
                    "Function " + renamed.getName() + " was not renamed to " + newName);
            await(() -> newName.equals(portalName(service, analysed, functionID)), RENAME_TIMEOUT,
                    "The rename to " + newName + " did not reach the portal");
            pause();
        } finally {
            program.withTransaction("Restore function name", () -> renamed.getSymbol()
                    .setNameAndNamespace(originalPortalName, originalNamespace, SourceType.USER_DEFINED));
            await(() -> originalPortalName.equals(portalName(service, analysed, functionID)), RENAME_TIMEOUT,
                    "The portal name was not restored to " + originalPortalName);
        }
        close(matching);
    }

    private static String portalName(GhidraRevengService service, GhidraRevengService.AnalysedProgram analysed,
                                     TypedApiInterface.FunctionID functionID) {
        return service.getApi().getFunctionInfo(analysed.analysisID()).stream()
                .filter(info -> info.functionID().equals(functionID))
                .findFirst().orElseThrow().functionName();
    }

    private static Function functionAt(Program program, JTable results, int row) {
        var address = program.getAddressFactory().getAddress((String) results.getValueAt(row, ADDRESS_COLUMN));
        return program.getFunctionManager().getFunctionAt(address);
    }

    private static String matchedName(JTable results, int row) {
        return (String) results.getValueAt(row, MATCHED_FUNCTION_COLUMN);
    }

    private static boolean isRenameable(Function function, String newName) {
        return !function.isThunk()
                && function.getSymbol().getSource() != SourceType.USER_DEFINED
                && !newName.contains(" ")
                // Ghidra turns "::" into namespaces, so the local name would differ from the match.
                && !newName.contains("::")
                && !newName.equals(function.getName());
    }

    private static JMenuItem showingMenuItem(String text) {
        return runSwing(() -> Arrays.stream(Window.getWindows())
                .flatMap(window -> findComponents(window, JMenuItem.class).stream())
                .filter(item -> item.isShowing() && text.equals(item.getText()))
                .findFirst().orElse(null));
    }

    private static GhidraRevengService addLiveService(PluginTool tool) {
        var service = new GhidraRevengService(new ApiInfo(
                requiredEnv("REVENG_API_URL"), requiredEnv("REVENG_PORTAL_URL"), requiredEnv("REVENG_API_KEY")));
        var serviceManager = (ServiceManager) getInstanceField("serviceMgr", tool);
        serviceManager.addService(GhidraRevengService.class, service);
        return service;
    }

    private static String requiredEnv(String name) {
        var value = System.getenv(name);
        assertTrue(name + " must be set", value != null && !value.isBlank());
        return value;
    }

    // ProgramLoader replaces these deprecated calls but does not exist before Ghidra 12.0.
    @SuppressWarnings("removal")
    private Program importAndAnalyse(File binary) throws Exception {
        var program = AutoImporter.importByUsingBestGuess(
                binary, env.getProject(), "/", this, new MessageLog(), TaskMonitor.DUMMY).getPrimaryDomainObject();
        var analysis = AutoAnalysisManager.getAnalysisManager(program);
        int tx = program.startTransaction("Auto analysis");
        try {
            analysis.initializeOptions();
            analysis.reAnalyzeAll(null);
            analysis.startAnalysis(TaskMonitor.DUMMY);
        } finally {
            program.endTransaction(tx, true);
        }
        return program;
    }

    private static void pause() {
        sleep(STEP_DELAY_MS);
    }

    private static void await(BooleanSupplier condition, Duration timeout, String message) {
        long deadline = System.nanoTime() + timeout.toNanos();
        boolean met;
        while (!(met = condition.getAsBoolean()) && System.nanoTime() < deadline) {
            sleep(DEFAULT_WAIT_DELAY);
        }
        assertTrue(message, met);
    }
}
