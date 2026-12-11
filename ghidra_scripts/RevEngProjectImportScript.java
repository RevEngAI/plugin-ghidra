// Starts a RevEng.AI analysis for the current program and attaches the program to it.
// Programs already attached to an analysis are skipped.
// Run over a whole project in headless mode:
//   analyzeHeadless <project_dir> <project_name> -process -recursive -noanalysis \
//       -scriptPath <ghidra_user_settings>/Extensions/plugin-ghidra/ghidra_scripts -postScript RevEngProjectImportScript.java
// Reads the API key and host from ~/.reai/reai.json.
//@category RevEng.AI
import ai.reveng.toolkit.ghidra.core.services.api.GhidraRevengService;
import ai.reveng.toolkit.ghidra.core.services.api.types.ApiInfo;
import ai.reveng.toolkit.ghidra.core.tasks.ProjectImport;
import ai.reveng.toolkit.ghidra.plugins.ReaiPluginPackage;
import ghidra.app.script.GhidraScript;

public class RevEngProjectImportScript extends GhidraScript {
    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            printerr("No program open");
            return;
        }
        var service = new GhidraRevengService(ApiInfo.fromConfig(ReaiPluginPackage.DEFAULT_CONFIG_PATH));
        var analysisID = ProjectImport.start(service, currentProgram);
        if (analysisID.isEmpty()) {
            println("%s: already attached, skipped".formatted(currentProgram.getDomainFile().getPathname()));
            return;
        }
        println("%s: analysis %d started".formatted(currentProgram.getDomainFile().getPathname(),
                analysisID.get().id()));
    }
}
