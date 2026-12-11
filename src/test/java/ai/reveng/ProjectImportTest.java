package ai.reveng;

import ai.reveng.model.CurrentUser;
import ai.reveng.toolkit.ghidra.core.services.api.AnalysisOptionsBuilder;
import ai.reveng.toolkit.ghidra.core.services.api.GhidraRevengService;
import ai.reveng.toolkit.ghidra.core.services.api.TypedApiInterface.AnalysisID;
import ai.reveng.toolkit.ghidra.core.services.api.TypedApiInterface.BinaryHash;
import ai.reveng.toolkit.ghidra.core.services.api.mocks.UnimplementedAPI;
import ai.reveng.toolkit.ghidra.core.services.api.types.AnalysisScope;
import ai.reveng.toolkit.ghidra.core.tasks.ProjectImport;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Program;
import org.junit.Test;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.Assert.assertEquals;

public class ProjectImportTest extends RevEngMockableHeadedIntegrationTest {

    private static final AnalysisID ANALYSIS = new AnalysisID(42);

    private static class RecordingApi extends UnimplementedAPI {
        private final CurrentUser.TierEnum tier;
        private final Program program;
        final List<AnalysisOptionsBuilder> started = new ArrayList<>();

        RecordingApi(CurrentUser.TierEnum tier, Program program) {
            this.tier = tier;
            this.program = program;
        }

        @Override
        public BinaryHash upload(Path binPath) {
            return new BinaryHash(program.getExecutableSHA256());
        }

        @Override
        public AnalysisID analyse(AnalysisOptionsBuilder options) {
            started.add(options);
            return ANALYSIS;
        }

        @Override
        public CurrentUser getMe() {
            return new CurrentUser().tier(tier);
        }
    }

    private Program importedProgram() throws Exception {
        var program = newX64Program().getProgram();
        importedFrom(program, "/nonexistent/original.bin", "original binary".getBytes());
        return program;
    }

    @Test
    public void startsPrivateAnalysisAndAttachesProgram() throws Exception {
        var program = importedProgram();
        var api = new RecordingApi(CurrentUser.TierEnum.REVERSER, program);
        var service = new GhidraRevengService(api);

        assertEquals(Optional.of(ANALYSIS), ProjectImport.start(service, program));
        assertEquals(ANALYSIS, service.getKnownProgram(program).orElseThrow().analysisID());
        assertEquals(AnalysisScope.PRIVATE, api.started.getFirst().getScope());
    }

    @Test
    public void sendsFunctionBoundaries() throws Exception {
        var builder = newX64Program();
        builder.createMemory("code", "0x1000", 0x100);
        builder.createEmptyFunction("main", "0x1000", 16, Undefined.getUndefinedDataType(4));
        var program = builder.getProgram();
        importedFrom(program, "/nonexistent/original.bin", "original binary".getBytes());
        var api = new RecordingApi(CurrentUser.TierEnum.REVERSER, program);

        ProjectImport.start(new GhidraRevengService(api), program);

        var boundary = api.started.getFirst().toAnalysisCreateRequest().getSymbols().getFunctionBoundaries().getFirst();
        assertEquals("main", boundary.getMangledName());
        assertEquals(Long.valueOf(0x1000), boundary.getStartAddress());
        assertEquals(Long.valueOf(0x100f), boundary.getEndAddress());
        assertEquals(Boolean.TRUE, boundary.getIncludeInAnalysis());
    }

    @Test
    public void startsPublicAnalysisOnEnthusiastTier() throws Exception {
        var program = importedProgram();
        var api = new RecordingApi(CurrentUser.TierEnum.ENTHUSIAST, program);

        ProjectImport.start(new GhidraRevengService(api), program);

        assertEquals(AnalysisScope.PUBLIC, api.started.getFirst().getScope());
    }

    @Test
    public void skipsAttachedProgram() throws Exception {
        var program = importedProgram();
        var api = new RecordingApi(CurrentUser.TierEnum.REVERSER, program);
        var service = new GhidraRevengService(api);
        service.registerAnalysisForProgram(program, new AnalysisID(7));

        assertEquals(Optional.empty(), ProjectImport.start(service, program));
        assertEquals(List.of(), api.started);
    }
}
