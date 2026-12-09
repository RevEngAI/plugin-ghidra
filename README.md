# RevEng.AI Ghidra Plugin

[Discord](https://discord.com/invite/ZwQTvzfSbA)

### AI Assisted Binary Analysis

Released as open source by RevEng.ai - https://reveng.ai

## Description

The RevEng.AI Ghidra plugins allows you to interact with our API from within Ghidra.
This allows you to upload your currently open binary for analysis,
and use it for Binary Code Similarity to help you Reverse Engineer stripped binaries.

## Table of contents

- [Key Features](#key-features)
- [Installation](#installation)
  - [Loading the Plugin](#loading-the-plugin)
  - [Enabling the Plugin](#enabling-the-plugin)
- [Usage](#usage)
  - [Configuration](#configuration)
  - [Analysis](#analysis)
    - [Importing Ghidra projects](#importing-ghidra-projects)
  - [Function Matching](#function-matching)
    - [Individual function matching and renaming](#individual-function-matching-and-renaming)
    - [Batch function matching and renaming](#batch-function-matching-and-renaming)
  - [AI Decompilation](#ai-decompilation)
- [Contributing](#contributing)
  - [Building from Source](#building-from-source)
  - [Running Tests](#running-tests)
  - [Reporting Bugs](#reporting-bugs)
    - [Known Issues](#known-issues)

## Key features

* Create a RevEng.AI analysis for the open binary, or attach to one that already exists in the portal
* Match functions against the RevEng.AI dataset and rename them, either one at a time or across the whole binary
* A Similar Functions window that follows the cursor and diffs the selected function against each match
* AI Decompilation, with a natural language explanation of what the function does
* Agent Chat: ask the RevEng.AI agent about the current binary and let it rename and re-type functions
* Sync With Portal: apply the names, function signatures and data types the portal holds for your analysis, and push local renames back up. Local type and signature edits go up on their own as you make them
* Automatic sync of the names and data types recovered by the server-side auto-unstrip pass

## Installation

### Install script

Close Ghidra, then run:

```sh
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/RevEngAI/plugin-ghidra/main/install.sh | bash
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/RevEngAI/plugin-ghidra/main/install.ps1 | iex
```

The script finds your Ghidra installs (asking which one if several), downloads the matching release, installs it and enables the plugins in the CodeBrowser.
Set `GHIDRA_INSTALL_DIR` to target a specific install, or `REVENG_PLUGIN_VERSION` (e.g. `v1.1.2`) to pin a release.

### Manual installation

The builds for latest stable version of the RevEng.AI Ghidra plugin for common Ghidra versions can be downloaded from the [Releases](https://github.com/revengai/plugin-ghidra/releases/latest) page.

### Updating

The plugin checks GitHub for a new release when Ghidra starts. If it finds one, it downloads the build for your Ghidra version in the background and checks it against the SHA-256 checksum GitHub publishes for the release. It then installs that build when you close Ghidra, so the new version runs the next time you start Ghidra.
The download is kept in `reai-plugin-update/` in your Ghidra user settings folder until it is installed.

This only works when the plugin is installed in your user `Extensions` folder, which is where the install script and `Install Extensions` put it.
You can turn off the check or the automatic install with `Check for updates` and `Install updates automatically` under `Edit` -> `Tool Options...` -> `RevEngAI Options` in the CodeBrowser. With the automatic install off, the plugin only tells you about new releases and links to the download.

### Supported Ghidra versions

We support all versions compatible with Ghidra 11.4+. Ghidra 11.4 through 12.1.x run on Java 21;
Ghidra 12.2 requires Java 25 and Gradle 9.1, so the release page carries a separate build for it.

#### Building your own plugin (for custom Ghidra forks and versions)

If you are using a custom version of Ghidra (e.g. nightly builds), then you need to build your own version of the plugin against it,
otherwise Ghidra complains about a version mismatch when trying to install the plugin.
You can do this via `./gradlew -PGHIDRA_INSTALL_DIR=/opt/ghidra buildExtension`, and then use the zip from the `dist/` folder.

### Loading the plugin

1. Launch Ghidra.
2. Navigate to the `Install Extensions` window.
   * `File` -> `Install Extensions...`
3. Click the green "+" icon in the top-right corner.
4. Select the downloaded ZIP file to load the plugin into Ghidra.
5. Click the "OK" button to exit the `Install Extensions` window.
6. Restart Ghidra when prompted.

### Enabling the plugin

Once installed, you can enable the plugin via the `Configure` tool from the Code Browser.

1. Open the Code Browser window
2. Navigate to Ghidra's Configure tool
   - `File` -> `Configure`
3. Click `Configure` under the `RevEng.AI` plugin group
4. Select the checkbox next to every plugin in the list: `AgentChatPlugin`, `AnalysisManagementPlugin`, `BinarySimilarityPlugin`, `LoggingPlugin` and `ReaiAPIServicePlugin`

`ReaiAPIServicePlugin` and `LoggingPlugin` provide the API and logging services that the three feature plugins require, so all five need to be enabled.

![Plugins Configuration Window](screenshots/plugins-configuration-window.png)

## Usage

In this section, we provide an example workflow for our plugin that uses test binaries from `src/test/resources`.

Once the plugin is loaded, there will be additional menu entries in the toolbar under `RevEng.AI`.

### Configuration

The first thing we need to do is configure the plugin with our API key and the host to use.

When you load the plugin for the first time, or by selecting `RevEng.AI -> Configure`, you will be guided through the configuration process.

![Config Window](screenshots/configuration-window.png)

> Enter your API Key from the [RevEng.AI Portal](https://portal.reveng.ai/settings) into the API Key field
> where they will be validated and saved for future use.


### Analysis

You are now ready to analyse a binary.

Import `src/test/resources/fdupes` into Ghidra and then create a new RevEng analysis, by going to `RevEng.AI -> Analysis -> Create New`.
Usually it's enough to use the default options, but you can also select a specific architecture if you want to.

![Upload Dialog](screenshots/upload-dialog-v2.png)

> We are using `fdupes` with symbols to allow the model to learn what these functions look like, and to provide meaningful labels that we can use later to rename similar binaries.

You can check the status of your request by selecting `RevEng.AI -> Analysis -> Check status` from the same menu.
Starting an analysis also triggers a background Ghidra thread that will periodically check the status
and pop a notification when the analysis is complete.

#### Importing Ghidra projects

`RevEngProjectImportScript.java` starts an analysis for every program in a project and attaches the program to it. Programs already attached are skipped, so the script can be rerun.

```sh
<ghidra>/support/analyzeHeadless <project_dir> <project_name> -process -recursive -noanalysis \
    -scriptPath <ghidra_user_settings>/Extensions/plugin-ghidra/ghidra_scripts -postScript RevEngProjectImportScript.java
```

It reads the API key and host from `~/.reai/reai.json`, so configure the plugin first. Function boundaries come from the functions saved in each program, so run Ghidra's auto-analysis on programs before importing them, or drop `-noanalysis`. Analyses are private unless your tier only allows public ones.

### Function Matching

The function matching tool allows you to rename functions in a binary based on similarity to functions in our database.
It is a manual process that can be done on a per-function basis, or in batch mode for the entire binary. It allows you 
to have more control over which functions are renamed, and when as well as the ability to review the suggested names before
applying them.

#### Individual function matching and renaming

We now have uploaded `fdupes` to our dataset, meaning we can now use it for our binary similarity tasks. Let's see how this works on a stripped version of `fdupes`.

Import `src/test/resources/fdupes.stripped` using the same steps as before. Once this has been completed, you can move on to the next step.

With `fdupes.stripped` open in Ghidra, select a function in Ghidra's listing or decompiler view, and `Right-Click -> Match function`.
This will open the function matching and renaming window.      

![Function Matching Action](screenshots/function-matching-action.png)
![Function Matching Window](screenshots/function-matching-window-2.png)

Adjust the filters as necessary and when ready click `Match Functions`. This will return up to 25 candidate matches for
the selected function. You can then decide to rename the function to one of the suggested names by clicking `Rename Selected`.

You can always update the filters and click `Match Functions` again to update the returned functions based on updated filters.

#### Batch function matching and renaming

You can also batch analyse the binary to rename functions using the `Function Matching` tool. You can access it by 
selecting `RevEng.AI -> Function Matching` from the menu.

![Binary Function Matching Window](screenshots/binary-function-matching-window.png)

Similar to the individual function matching window, you can adjust the filters as necessary.
When ready, click `Match Functions` to start the matching process. Once you get the results back you can either
rename all the functions or select specific functions to rename.

### AI Decompilation

The `AI Decompilation` tool allows you to get AI generated decompilation of selected functions. You can access it by
right-clicking on a function in Ghidra's listing or decompiler view and selecting `AI Decompilation`.

The window will show you the AI generated decompilation of the selected function as well as a
natural language explanation of what the function does.

The window can be pinned by dragging the blue top bar and will update as you select different functions in Ghidra.

![AI Decompilation Window](screenshots/ai-decompilation.png)

## Contributing

We welcome pull requests from the community.

The plugin is still undergoing active development currently, and we are looking for feedback on how to improve it.


### Code Overview

The extension is decomposed into several Ghidra plugins, all in `src/main/java/ai/reveng/toolkit/ghidra/plugins`.

Two of them exist only to provide shared services: **ReaiAPIServicePlugin** handles the API credentials and
provides `GhidraRevengService`, the single entry point to the RevEng.AI API, and **LoggingPlugin** provides
`ReaiLoggingService`. The feature plugins — **AnalysisManagementPlugin**, **BinarySimilarityPlugin** and
**AgentChatPlugin** — declare those services in their `servicesRequired` and acquire them from the tool.

You should therefore group related features into a feature plugin, and then acquire services as required.
This gives users the flexibility to enable / disable features based on their use-case and/or preferences.

### Building from source

Gradle can be used to build the plugin from its source code.

#### No Eclipse

1. Clone the GitHub repository.
   ```
   git clone https://github.com/RevEngAI/plugin-ghidra.git
   ```

2. Enter the repository and build with the Gradle wrapper.
   ```
   cd plugin-ghidra
   ./gradlew -PGHIDRA_INSTALL_DIR=<ghidra_install_dir> buildExtension
   ```
   * Replace `<ghidra_install_dir>` with the path to your local Ghidra installation path.

3. After building, the plugin ZIP file will be located in the `dist/` folder.

#### Using Eclipse

Developing in Eclipse is the prefered method, but it does require some setup on the developers part, below is a (non-exhaustive) summary of what you need to do.

1. Import the project into Eclipse
2. Under **Preferences -> Gradle**
   - Add a Program Argument: `-PGHIDRA_INSTALL_DIR=PATH2GHIDRA`
3. Link you project with Ghidra using GhidraDev
4. Update your classpath to point at `jar`'s in `lib/`
   - Again this can be found in your project `preferences`

### Running tests

Unit and integration tests run offline against a mocked API:

```
./gradlew -PGHIDRA_INSTALL_DIR=<ghidra_install_dir> test
```

#### End-to-end tests

End-to-end tests open Ghidra and drive the plugin through its menus and dialogs against a live RevEng.AI API.
They import `src/test/resources/fdupes`, attach it to an existing analysis, run function matching with debug symbols only,
and rename one function from its match.

Before running them, [create an analysis](#analysis) of `src/test/resources/fdupes` with your account and wait for it to complete.

```
export REVENG_API_KEY=<your_api_key>
export REVENG_API_URL=https://api.reveng.ai
export REVENG_PORTAL_URL=https://portal.reveng.ai
./gradlew -PGHIDRA_INSTALL_DIR=<ghidra_install_dir> e2eTest
```

* The renamed function is restored to its original name at the end of the test.
* Set `REVENG_E2E_STEP_DELAY_MS` (e.g. `3000`) to pause between steps and watch the test run.
* On a machine without a display, run Gradle under `xvfb-run`.

### Reporting Bugs

If you've found a bug in the plugin, please open an issue via [GitHub](https://github.com/RevEngAi/plugin-ghidra/issues/new/choose), or create a post on our [Discord](https://discord.com/invite/ZwQTvzfSbA).

#### Known Issues

_Plugin configuration is not appearing after installation:_

Check that the downloaded folder is called `plugin-ghidra` and not `plugin-ghidra-2` due to multiple downloads of the same folder.
