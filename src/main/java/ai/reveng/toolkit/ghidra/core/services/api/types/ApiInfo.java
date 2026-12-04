package ai.reveng.toolkit.ghidra.core.services.api.types;

import ai.reveng.toolkit.ghidra.core.models.ReaiConfig;
import com.google.gson.Gson;
import org.json.JSONException;

import java.io.FileNotFoundException;
import java.io.FileReader;
import java.net.URI;
import java.nio.file.Path;

public record ApiInfo(
        URI hostURI,
        URI portalURI,
        String apiKey
) {
    public ApiInfo(String hostURI, String portalURI, String apiKey) {
        this(URI.create(normaliseHost(hostURI)), URI.create(normaliseHost(portalURI)), apiKey);
    }

    @Override
    public String toString() {
        return "ApiInfo[hostURI=%s, portalURI=%s, apiKey=***]".formatted(hostURI, portalURI);
    }

    public static String normaliseHost(String host) {
        var normalised = host.strip().replaceAll("/+$", "");
        return normalised.isEmpty() || normalised.contains("://") ? normalised : "https://" + normalised;
    }

    public static ApiInfo fromConfig(Path configFilePath) throws FileNotFoundException {
        ReaiConfig config;
        try (FileReader reader = new FileReader(configFilePath.toString())) {
            config = new Gson().fromJson(reader, ReaiConfig.class);
        } catch (FileNotFoundException e) {
            throw e;
        } catch (java.io.IOException e) {
            throw new RuntimeException("Failed to read config file: " + configFilePath, e);
        }
        if (config == null || config.getPluginSettings() == null) {
            throw new JSONException("Invalid config file: pluginSettings missing");
        }
        var apikey = config.getPluginSettings().getApiKey();
        var hostname = config.getPluginSettings().getHostname();
        var portalHostname = config.getPluginSettings().getPortalHostname();
        if (    hostname == null || hostname.isEmpty() ||
                apikey == null || apikey.isEmpty() ||
                portalHostname == null || portalHostname.isEmpty()) {
            throw new JSONException("Invalid config file: hostname, apiKey and portal must be set");
        }
        return new ApiInfo(hostname, portalHostname, apikey);
    }
}
