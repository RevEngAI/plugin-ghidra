package ai.reveng.toolkit.ghidra.core.tasks;

import ai.reveng.invoker.ApiException;
import ai.reveng.model.CurrentUser;
import ai.reveng.toolkit.ghidra.core.services.api.AnalysisOptionsBuilder;
import ai.reveng.toolkit.ghidra.core.services.api.GhidraRevengService;
import ai.reveng.toolkit.ghidra.core.services.api.TypedApiInterface;
import ai.reveng.toolkit.ghidra.core.services.api.types.AnalysisScope;
import ghidra.program.model.listing.Program;

import java.util.Optional;

public final class ProjectImport {

    private ProjectImport() {}

    /// The new analysis, or empty if the program is already attached to one.
    public static Optional<TypedApiInterface.AnalysisID> start(GhidraRevengService service, Program program)
            throws ApiException {
        if (service.getKnownProgram(program).isPresent()) {
            return Optional.empty();
        }
        var options = AnalysisOptionsBuilder.forProgram(program)
                .skipCapabilities(true)
                .scope(scopeFor(service.getApi().getMe()));
        service.upload(program);
        return Optional.of(service.startAnalysis(program, options).analysisID());
    }

    private static AnalysisScope scopeFor(CurrentUser user) {
        return user.getTier() == CurrentUser.TierEnum.ENTHUSIAST ? AnalysisScope.PUBLIC : AnalysisScope.PRIVATE;
    }
}
