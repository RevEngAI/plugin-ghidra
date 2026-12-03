package ai.reveng.toolkit.ghidra.core.services.api;

import org.junit.Test;

import java.lang.reflect.Method;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class SdkSchemaTest {

    private static final int[] PINNED = {4, 4, 0};

    @Test
    public void installedSdkIsAtLeastPinned() {
        int[] installed = installedSdkVersion();
        assertTrue(
                "ai.reveng:sdk " + render(installed) + " is older than the pinned " + render(PINNED),
                compare(installed, PINNED) >= 0
        );
    }

    @Test
    public void apiClientsExposeMethodsThePluginCalls() {
        Map<String, String[]> apis = new LinkedHashMap<>();
        apis.put("ai.reveng.api.ConfigApi", new String[]{"getConfig", "v3GetModels"});
        apis.put("ai.reveng.api.SearchApi", new String[]{"searchBinaries"});
        apis.put("ai.reveng.api.CollectionsApi", new String[]{"v3ListCollections"});
        apis.put("ai.reveng.api.AuthenticationUsersApi", new String[]{"v3ListUsers"});
        // The tier gates the private-scope option in the analysis dialog.
        apis.put("ai.reveng.api.IamUsersApi", new String[]{"getMe"});
        apis.put("ai.reveng.api.AnalysesCoreApi", new String[]{
                "v3CreateAnalysis", "getAnalysisStatus", "getAnalysisBasicInfo_0",
                "startAnalysisFunctionMatching", "getAnalysisFunctionMatchingStatus", "getAnalysisFunctionMatches",
                "v3GetAnalysisLogs", "v3ListAnalyses", "v3GetAnalysisAutoUnstripStatus"});
        apis.put("ai.reveng.api.BinariesApi", new String[]{"v3UploadFile"});
        apis.put("ai.reveng.api.FunctionsCoreApi", new String[]{
                "startFunctionsMatching", "getFunctionsMatchingStatus", "getFunctionsMatches",
                "listAnalysisFunctions", "v3CanonicalizeFunctionNames",
                // v3 endpoints; the generator suffixes _0 where the deprecated v2 name collides.
                "getFunctionBlocks_0", "getFunctionDetails_0"});
        apis.put("ai.reveng.api.FunctionsRenamingHistoryApi", new String[]{"batchRenameFunctions"});
        // Agent chat. The two reads go through the call form: an event's `data` is an anyOf over
        // the per-type payload schemas with no required field anywhere, so the generated model
        // matches the first variant for every payload and drops the leaf fields.
        apis.put("ai.reveng.api.ConversationsApi", new String[]{
                "createConversation", "listConversations", "sendMessage", "cancelRun", "confirmTool",
                "getConversationCall", "streamEventsCall"});
        apis.put("ai.reveng.api.DataTypesApi", new String[]{
                "v3ListFunctionSignaturesCall", "v3ListAnalysisDataTypesCall",
                "v3GetFunctionSignatureHistory",
                // The write path: the two batch data-type endpoints go through the call form
                // because their responses embed DataTypeEntry, while the singular signature write
                // uses the typed form so its status code survives on the ApiException.
                "v3CreateAnalysisDataTypesCall", "v3UpdateAnalysisDataTypesCall",
                "v3UpdateFunctionSignature"});
        apis.put("ai.reveng.api.FunctionsAiDecompilationApi", new String[]{
                "createAiDecompilation", "getAiDecompilation", "getAiDecompilationStatus",
                "v3GetAiDecompilationTokens", "v3UpsertAiDecompilationOverrides",
                "v3GetAiDecompilationLineAttributions",
                "getAiDecompilationSummary", "getAiDecompilationSummaryStatus",
                "getAiDecompilationInlineComments", "getAiDecompilationInlineCommentsStatus",
                "patchAiDecompilationInlineComment", "deleteAiDecompilationInlineComment",
                "regenerateAiDecompilationSummary", "regenerateAiDecompilationInlineComments",
                "upsertAiDecompilationRating"});

        List<String> missing = new ArrayList<>();
        for (Map.Entry<String, String[]> entry : apis.entrySet()) {
            requireMethods(missing, entry.getKey(), entry.getValue());
        }
        assertTrue("SDK API surface drifted: " + missing, missing.isEmpty());
    }

    @Test
    public void modelTypesExposeAccessorsThePluginReliesOn() {
        List<String> missing = new ArrayList<>();

        // The data-type read path deserialises DataTypeEntry itself (see ServerDataTypeReader), so
        // what has to stay stable is the signature surface around it: the entries the plugin reads
        // out of the /v3/functions/signatures body, and the history models it reads whole.
        requireMethods(missing, "ai.reveng.model.BatchFunctionSignatureEntry",
                "getAnalysisId", "getFunctionId", "getFunctionName", "getHasSignature",
                "getParameters", "getReturnDataTypeId");
        requireMethods(missing, "ai.reveng.model.SignatureParameterEntry",
                "getName", "getOrdinal", "getDataTypeId", "getBitLength");
        requireMethods(missing, "ai.reveng.model.GetFunctionSignatureHistoryBody", "getVersions");

        // The write path builds request bodies out of generated models — serialisation of the
        // oneOf unions works even though deserialisation does not — so their setters are the
        // surface that has to stay put.
        requireMethods(missing, "ai.reveng.model.CreateAnalysisDataTypesInputBody", "setDataTypes");
        requireMethods(missing, "ai.reveng.model.UpdateAnalysisDataTypesInputBody", "setDataTypes");
        requireMethods(missing, "ai.reveng.model.CreateDataTypeEntry", "getActualInstance");
        requireMethods(missing, "ai.reveng.model.UpdateDataTypeEntry", "getActualInstance");
        requireMethods(missing, "ai.reveng.model.CreateStructDataType",
                "kind", "name", "namespace", "size", "definition");
        requireMethods(missing, "ai.reveng.model.UpdateStructDataType",
                "kind", "dataTypeId", "name", "namespace", "size", "definition");
        requireMethods(missing, "ai.reveng.model.DataTypeMemberEntry",
                "name", "offset", "size", "dataTypeId", "isBitfield", "bitOffset", "bitSize");
        requireMethods(missing, "ai.reveng.model.DataTypeEnumValueEntry", "name", "value");
        requireMethods(missing, "ai.reveng.model.DataTypeFunctionParameterEntry",
                "ordinal", "size", "name", "dataTypeId");
        requireMethods(missing, "ai.reveng.model.StructDefinition", "members");
        requireMethods(missing, "ai.reveng.model.UnionDefinition", "members");
        requireMethods(missing, "ai.reveng.model.EnumDefinition", "values");
        requireMethods(missing, "ai.reveng.model.TypedefDefinition", "targetDataTypeId");
        requireMethods(missing, "ai.reveng.model.PointerDefinition", "pointeeDataTypeId");
        requireMethods(missing, "ai.reveng.model.ArrayDefinition", "count", "elementDataTypeId");
        requireMethods(missing, "ai.reveng.model.FunctionTypeDefinition",
                "parameters", "returnDataTypeId");
        requireMethods(missing, "ai.reveng.model.UpdateFunctionSignatureInputBody",
                "setCallingConvention", "setParameters", "setReturnDataTypeId");
        requireMethods(missing, "ai.reveng.model.SignatureParameterInput",
                "ordinal", "name", "dataTypeId", "bitLength", "storage");
        requireMethods(missing, "ai.reveng.model.SignatureStorageInput", "kind", "location");
        requireMethods(missing, "ai.reveng.model.FunctionSignatureVersion",
                "getValue", "getUpdatedAt", "getUpdatedBy");

        requireMethods(missing, "ai.reveng.model.CreateRequest",
                "getFilename", "getSha256Hash", "getTags", "getAnalysisScope");
        requireMethods(missing, "ai.reveng.model.BinaryConfig", "setIsa", "setFileFormat", "setPlatform");
        requireMethods(missing, "ai.reveng.model.UploadOutputBody", "getSha256Hash");
        requireMethods(missing, "ai.reveng.model.OperationCreateMetadataCreateResult",
                "getMetadata", "getResponse");
        requireMethods(missing, "ai.reveng.model.StartMatchingForAnalysisInputBody",
                "getMinSimilarity", "getResultsPerFunction", "getFilters");
        requireMethods(missing, "ai.reveng.model.StartMatchingForFunctionsInputBody",
                "getFunctionIds", "getResultsPerFunction", "getFilters", "getMinSimilarity");
        requireMethods(missing, "ai.reveng.model.MatchFilters",
                "getCollectionIds", "getBinaryIds", "getDebugTypes", "getDebug", "getIncludeUserDebug", "getPlatforms", "getArchitectures", "getUserIds");
        requireMethods(missing, "ai.reveng.model.ListPublicUsersOutputBody", "getResults");
        requireMethods(missing, "ai.reveng.model.PublicUserBody", "getUserId", "getUsername");
        requireMethods(missing, "ai.reveng.model.GetMatchesOutputBody", "getMatches", "getStatus");
        // Matching is polled on the status body; its step fields drive the progress text and its
        // error-level messages become the failure reason.
        requireMethods(missing, "ai.reveng.model.GetMatchesStatusOutputBody",
                "getStatus", "getStep", "getStepIndex", "getStepsTotal", "getMessages");
        requireMethods(missing, "ai.reveng.model.ProgressMessage", "getLevel", "getText", "getTimestamp");
        requireMethods(missing, "ai.reveng.model.FunctionMatch", "getFunctionId", "getMatchedFunctions");
        requireMethods(missing, "ai.reveng.model.MatchedFunction",
                "getFunctionId", "getFunctionName", "getMangledName", "getBinaryName", "getSha256Hash",
                "getDebug", "getSimilarity", "getConfidence", "getAnalysisId");
        requireMethods(missing, "ai.reveng.model.BatchRenameInputBody", "setFunctions");
        requireMethods(missing, "ai.reveng.model.BatchRenameItem",
                "setFunctionId", "setNewName", "setNewMangledName");
        requireMethods(missing, "ai.reveng.model.BatchRenameOutputBody", "getRenamedCount");

        // The v3 blocks body. Only the untyped basic_blocks value is read, by DisassemblyBlocksReader;
        // the spec gives it no schema, so this pins the one accessor that carries the disassembly.
        requireMethods(missing, "ai.reveng.model.DisassemblyOutputBody", "getBasicBlocks");

        // The v3 function list. total_count drives paging termination, and the entry accessors are
        // what FunctionInfo is built from.
        requireMethods(missing, "ai.reveng.model.ListAnalysisFunctionsOutputBody",
                "getFunctions", "getTotalCount");
        requireMethods(missing, "ai.reveng.model.AnalysisFunctionEntry",
                "getFunctionId", "getFunctionName", "getMangledName", "getFunctionVaddr",
                "getFunctionSize");

        // The supported models; analyses on any other model are hidden from the Recent Analyses table.
        requireMethods(missing, "ai.reveng.model.GetModelsOutputBody", "getModels");

        requireMethods(missing, "ai.reveng.model.AnalysisBasicInfoOutputBody",
                "getBinaryName", "getSha256Hash", "getModelName");

        // The v3 analysis log. Every entry field is rendered into the log view's single string.
        requireMethods(missing, "ai.reveng.model.GetAnalysisLogsOutputBody", "getEntries");
        requireMethods(missing, "ai.reveng.model.AnalysisLogEntry",
                "getTimestamp", "getLevel", "getSource", "getText");

        // The v3 analysis list. next_page_token drives paging; AnalysisRecordBody is the row type
        // the Recent Analyses table is built on.
        requireMethods(missing, "ai.reveng.model.ListAnalysesOutputBody",
                "getResults", "getNextPageToken");
        requireMethods(missing, "ai.reveng.model.AnalysisRecordBody",
                "getAnalysisId", "getBinaryId", "getBinaryName", "getCreation", "getStatus",
                "getBaseAddress");

        requireMethods(missing, "ai.reveng.model.FunctionDetailsOutputBody",
                "getFunctionId", "getMangledName", "getFunctionVaddr", "getFunctionSize",
                "getAnalysisId", "getFunctionName");

        // Resolving a double-clicked identifier back to the token to override reads the tokenised
        // source and both name maps, which arrive unmerged.
        requireMethods(missing, "ai.reveng.model.GetTokensResponse",
                "getAiDecomp", "getPlaceholderToRenderedToken", "getPlaceholderToUserOverride");
        // Both maps hold different types. The rendered value is read out of either; the ids decide
        // whether a token names something this decompilation owns, and so whether it can be renamed
        // through the overrides endpoint at all.
        requireMethods(missing, "ai.reveng.model.RenderedToken",
                "getValue", "getDataTypeId", "getFunctionId", "getImportedFunctionId");
        requireMethods(missing, "ai.reveng.model.Token", "getValue");
        requireMethods(missing, "ai.reveng.model.LineAttributionsData",
                "getDisassemblyLineNumberToAiDecompilationLineNumbers");
        requireMethods(missing, "ai.reveng.model.UpsertOverridesInputBody", "getOverrides");

        // The AI decompilation poll: the decompilation itself, its pipeline progress while it runs,
        // then the summary and inline comments once it completes.
        requireMethods(missing, "ai.reveng.model.DecompilationData", "getStatus", "getDecompilation");
        requireMethods(missing, "ai.reveng.model.WorkflowProgress",
                "getStatus", "getStep", "getStepIndex", "getStepsTotal", "getMessages");
        requireMethods(missing, "ai.reveng.model.SummaryData", "getAiSummary", "getSummary");
        requireMethods(missing, "ai.reveng.model.CommentsData", "getInlineComments");
        requireMethods(missing, "ai.reveng.model.InlineComment", "getLine", "getComment");
        requireMethods(missing, "ai.reveng.model.PatchCommentBody", "comment", "line");

        requireMethods(missing, "ai.reveng.model.AutoUnstripStatusOutputBody", "getStatus");
        requireMethods(missing, "ai.reveng.model.CanonicalizeNamesInputBody", "names");
        requireMethods(missing, "ai.reveng.model.CanonicalizeNamesOutputBody", "getResults");
        requireMethods(missing, "ai.reveng.model.CanonicalName", "getName", "getCanonicalName");

        requireMethods(missing, "ai.reveng.model.CurrentUser", "getTier");
        requireMethods(missing, "ai.reveng.model.BaseResponseConfigResponse", "getData");
        requireMethods(missing, "ai.reveng.model.ConfigResponse", "getMaxFileSizeBytes");

        // The collection and binary pickers in the matching filters.
        requireMethods(missing, "ai.reveng.model.BaseResponseBinarySearchResponse", "getData");
        requireMethods(missing, "ai.reveng.model.BinarySearchResponse", "getResults");
        requireMethods(missing, "ai.reveng.model.BinarySearchResult", "getAnalysisId", "getBinaryName");
        requireMethods(missing, "ai.reveng.model.ListCollectionsOutputBody", "getResults");
        requireMethods(missing, "ai.reveng.model.CollectionListItemBody", "getCollectionId", "getCollectionName");

        assertTrue("SDK model surface drifted: " + missing, missing.isEmpty());
    }

    @Test
    public void analysisScopeEnumHasPluginMembers() {
        Class<?> scope = classOrNull("ai.reveng.model.AnalysisScope");
        assertNotNull("ai.reveng.model.AnalysisScope is missing from the SDK", scope);
        List<String> members = new ArrayList<>();
        for (Object constant : scope.getEnumConstants()) {
            members.add(((Enum<?>) constant).name());
        }
        assertTrue("AnalysisScope is missing PRIVATE/PUBLIC, has " + members,
                members.contains("PRIVATE") && members.contains("PUBLIC"));
    }

    private static int[] installedSdkVersion() {
        // Anchored on the invoker rather than a model class: models come and go between SDK
        // releases, and when the anchor disappears this assertion misreports the SDK as absent
        // from the classpath entirely.
        Class<?> anchor = classOrNull("ai.reveng.invoker.ApiClient");
        assertNotNull("ai.reveng:sdk is not on the test classpath", anchor);
        CodeSource codeSource = anchor.getProtectionDomain().getCodeSource();
        assertNotNull("Could not locate the ai.reveng:sdk code source", codeSource);
        String location = codeSource.getLocation().toString();
        Matcher matcher = Pattern.compile("sdk-(\\d+)\\.(\\d+)\\.(\\d+)").matcher(location);
        assertTrue("Could not parse the SDK version from " + location, matcher.find());
        return new int[]{
                Integer.parseInt(matcher.group(1)),
                Integer.parseInt(matcher.group(2)),
                Integer.parseInt(matcher.group(3))
        };
    }

    private static void requireMethods(List<String> missing, String className, String... methods) {
        Class<?> cls = classOrNull(className);
        if (cls == null) {
            missing.add(className + " (class)");
            return;
        }
        for (String method : methods) {
            if (!hasMethod(cls, method)) {
                missing.add(className + "#" + method);
            }
        }
    }

    private static boolean hasMethod(Class<?> cls, String name) {
        for (Method method : cls.getMethods()) {
            if (method.getName().equals(name)) {
                return true;
            }
        }
        return false;
    }

    private static Class<?> classOrNull(String name) {
        try {
            return Class.forName(name);
        } catch (ClassNotFoundException e) {
            return null;
        }
    }

    private static int compare(int[] a, int[] b) {
        for (int i = 0; i < Math.min(a.length, b.length); i++) {
            if (a[i] != b[i]) {
                return Integer.compare(a[i], b[i]);
            }
        }
        return Integer.compare(a.length, b.length);
    }

    private static String render(int[] version) {
        return Arrays.stream(version).mapToObj(Integer::toString).reduce((a, b) -> a + "." + b).orElse("");
    }
}
