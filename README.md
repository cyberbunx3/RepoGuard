# RepoGuard

Inspect before you trust.

RepoGuard checks a public GitHub repository or a public, ungated Hugging Face repository for
potential security risks before you download, install, or run it. It inspects four categories and
explains each finding in plain language:

- Malware indicators
- Known vulnerabilities
- Exposed secrets
- Suspicious code and permissions

RepoGuard uses static inspection. It is designed to read project files as data without running
them.

RepoGuard 0.1.0 is the intended first public release. See [CHANGELOG.md](CHANGELOG.md).

## Installation

RepoGuard needs **Python 3.12 or newer**. Installing it also downloads its two dependencies,
[FastAPI](https://fastapi.tiangolo.com/) 0.115 or newer and [Uvicorn](https://uvicorn.dev/)
0.30 or newer, which run the local browser interface.

RepoGuard has been tested on macOS with Python 3.12.16, 3.13.18, and 3.14.11.

### macOS

1. Install Python 3.14 from [python.org](https://www.python.org/downloads/macos/). The Python that
   comes with macOS may be too old.
2. Open the **Terminal** app and check that Python 3.14 is available:

   ```sh
   python3.14 --version
   ```

3. Download RepoGuard with Git and go into its folder:

   ```sh
   git clone https://github.com/cyberbunx3/RepoGuard.git
   cd RepoGuard
   ```

   If you downloaded the ZIP file from [GitHub](https://github.com/cyberbunx3/RepoGuard) instead,
   unzip it and go to that folder. For example, if it is in your Downloads folder, run
   `cd ~/Downloads/RepoGuard-main`.

4. Create a private Python environment for RepoGuard with the same Python interpreter, then
   install RepoGuard into it:

   ```sh
   python3.14 -m venv .venv
   source .venv/bin/activate
   python -m pip install .
   ```

5. Download the security reference data (see [Reference data](#reference-data)):

   ```sh
   repoguard update-reference
   ```

6. Start RepoGuard:

   ```sh
   repoguard serve
   ```

If you installed a different supported Python version, replace `python3.14` in both step 2 and
step 4 with that version's command, such as `python3.13`.

Next time, open Terminal, go back to the RepoGuard folder, and run `source .venv/bin/activate`
before using the `repoguard` command.

### Windows and Linux (unverified)

RepoGuard has not been tested on Windows or Linux, and neither platform is supported. The commands
below follow the usual Python setup on those systems, but they have not been confirmed to work.
Get the folder with `git clone https://github.com/cyberbunx3/RepoGuard.git`, then run the commands
below from inside it.

**Linux (unverified)**

```sh
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
repoguard update-reference
repoguard serve
```

**Windows PowerShell (unverified)**

```powershell
py -3 --version
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install .
repoguard update-reference
repoguard serve
```

## Reference data

RepoGuard checks dependencies against two kinds of reference data stored on your computer:

- **Vulnerability data:** known vulnerability advisories from [OSV](https://osv.dev).
- **Malicious-package data:** a separate dataset built from the
  [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) list.

Both datasets are kept for each of three ecosystems: `PyPI`, `npm`, and `crates.io`.

This data is not included with RepoGuard, and RepoGuard does not download or refresh it
automatically. Download it before your first inspection, and refresh it with the same command:

```sh
repoguard update-reference
```

To update only one ecosystem, add `--ecosystem`, for example
`repoguard update-reference --ecosystem npm`.

The command line and the browser interface share this data. Run the update command in a terminal
with the RepoGuard environment activated. The browser interface shows the status of each dataset
at the bottom of the page and cannot update it.

When a project has dependencies that need a dataset:

- **Missing or damaged data:** Those dependencies cannot be checked against that dataset, and the
  result is SCAN INCOMPLETE.
- **Outdated data:** Vulnerability data is outdated after 30 days and malicious-package data after
  7 days. Matches from outdated data are still shown, and the result is SCAN INCOMPLETE.
- **Excluded records:** If RepoGuard left out records it could not verify, scans that depend on
  them can also be SCAN INCOMPLETE.

Checks that do not use reference data still run, including Exposed secrets, Suspicious code and
permissions, and the other Malware indicators and Known vulnerabilities checks. Whenever coverage
is incomplete, RepoGuard reports SCAN INCOMPLETE instead of a clean result.

Run `repoguard update-reference` and inspect the project again when a report says that:

- no local vulnerability reference data is available, or the malicious-package reference list is
  unavailable;
- reference data for an ecosystem is unavailable, damaged, or could not be verified;
- reference data is past its 30-day or 7-day limit.

To keep both datasets current, run the update at least once a week. Excluded records come from the
source data itself, so updating may not clear those messages.

Each ecosystem is updated separately, and each of its two datasets is checked on its own. If one
dataset comes back empty, RepoGuard keeps that dataset's previous data and timestamp and still
updates the other dataset. If there is no previous data, the empty dataset stays missing. If the
download, the archive, or the final check of the new data fails, both datasets for that ecosystem
keep their previous data and timestamps. The command reports any failure and exits with `1`.

A full update downloads approximately 270 MB and stores approximately 110 MB on your computer.
These sizes are approximate and will change as the source data grows. Updates may take several
minutes.

On macOS, the data is stored in `~/Library/Application Support/RepoGuard/reference`. Set the
`REPOGUARD_REFERENCE_DIR` environment variable to use another folder.

## Usage

### Browser interface

```sh
repoguard serve
```

Your browser opens a local RepoGuard page. Paste a project link and choose **Inspect**. Use
**Cancel** to stop an inspection and **Quit** to close RepoGuard. If the page does not open, copy
the `http://127.0.0.1:...` address shown in the terminal into your browser.

### Command line

To be asked for a project link:

```sh
repoguard
```

To inspect a specific link, replace the example with your own:

```sh
repoguard inspect https://github.com/owner/project
```

To list the commands:

```sh
repoguard --help
```

Press Ctrl-C to cancel. The command exits with `0` when an inspection completes, `1` when it fails
or is incomplete, and `130` when it is cancelled. A completed inspection exits with `0` even when
it reports findings.

### Supported projects

- **GitHub:** public repositories, such as `https://github.com/owner/project`. Links to a branch
  (`/tree/branch`) or commit (`/commit/sha`) also work.
- **Hugging Face:** public, ungated models (`https://huggingface.co/owner/model`), datasets
  (`https://huggingface.co/datasets/owner/name`), and Spaces
  (`https://huggingface.co/spaces/owner/name`). Links to a revision (`/tree/revision`) also work.

Links must start with `https://`. Branch and revision names in links can contain only letters,
numbers, `.`, `_`, and `-`. Private GitHub repositories and private or gated Hugging Face
repositories are not supported.

## Understanding results

- **NO KNOWN ISSUES DETECTED:** The completed checks did not find known indicators. This does not
  prove the project is safe.
- **USE CAUTION:** Some indicators deserve a closer look before you trust the project.
- **HIGH RISK INDICATORS DETECTED:** Significant security indicators were found. Avoid downloading
  or trusting the project until they are investigated.
- **SCAN INCOMPLETE:** Some checks could not be completed. Any findings are still shown, with
  high-risk findings first.

Each finding explains what it means, why it matters, what could happen, and what to do next. It
also says how certain the match is.

### Incomplete scans

A scan is incomplete when RepoGuard could not check something it considers relevant. Common
reasons include missing, damaged, or outdated reference data, unsupported file or dependency
formats, unsupported programming languages, files that are too large, and download failures.

Read the **What was not inspected** section of the report. For reference data problems, see
[Reference data](#reference-data). Treat unchecked parts as unknown and be cautious before using
the project.

## What RepoGuard checks

- **Malware indicators:** Disguised or embedded programs, hidden payloads, pickle-based model
  files, safetensors headers, and dependencies on the malicious-package list. Pickle-based files
  are inspected by listing their instructions without loading them.
- **Known vulnerabilities:** Dependencies with known advisories, and a few insecure settings such
  as disabled TLS verification or enabled debug mode.
- **Exposed secrets:** Common API keys, tokens, private keys, and passwords in text files, and
  files with names that often hold secrets.
- **Suspicious code and permissions:** Python, JavaScript and TypeScript, and shell scripts, plus
  notebooks, Dockerfiles, GitHub workflows, and some configuration files. Detection for JavaScript,
  TypeScript, and shell is less thorough than for Python. Many other programming languages are
  reported as unsupported.

Dependencies are read from `requirements.txt` and similar files, `pyproject.toml`, `Pipfile`,
`Pipfile.lock`, `poetry.lock`, `package.json`, `package-lock.json`, and `Cargo.lock`. `Cargo.toml`
is compared with its `Cargo.lock` and is reported as unsupported when there is no lockfile.

### Dependency coverage

RepoGuard reads dependency files and requirements `-r` includes as plain data. Includes must stay
inside the project. When a lockfile sits next to its manifest, RepoGuard uses the lockfile and
compares the two. Non-registry sources, dynamic Python dependencies, and manifest and lockfile
mismatches make the scan incomplete. npm overrides and resolutions are read, and custom registries
in manifests or in `.npmrc`, `.yarnrc.yml`, `pnpm-workspace.yaml`, `bunfig.toml`, `pip.conf`,
`uv.toml`, `.cargo/config.toml` and similar files make the scan incomplete. Lockfile entries need a
confirmed source, readable versions, and every dependency they refer to.

Build-system dependencies and some tool-specific development environments in `pyproject.toml`, and
packages installed by Dockerfiles, workflows, lifecycle scripts, Makefiles, or shell installers,
are not discovered. When a dependency list names only direct dependencies, indirect ones are not
checked.

**Unreadable advisories.** When an advisory's affected versions cannot be read, a dependency on that
package is marked incomplete. A directly aliased advisory for the same package and ecosystem can
stand in for it only for the versions that alias demonstrably covers. Any uncovered versions stay
incomplete, and advisories whose coverage cannot be bounded, such as those with Git commit ranges
or unreadable range limits, always stay incomplete.

**Legacy PyPI versions.** OSV matches listed versions exactly and orders pre-PEP 440 PyPI releases,
such as nltk `2.0.1rc2-git`, before all other versions. Such a listed release is matched exactly
when the advisory has only readable ecosystem ranges, one of them starts at `0`, and every other
listed version falls inside those ranges. Otherwise the advisory stays incomplete.

## Privacy and network communication

RepoGuard uses the network to download projects and reference data. It inspects the downloaded
files on your computer. It has no accounts, telemetry, or scan history, and it does not upload
project contents or results.

RepoGuard connects to these services:

- **GitHub inspections:** `api.github.com` and `codeload.github.com`.
- **Hugging Face inspections:** `huggingface.co` and its file-delivery hosts, such as
  `cdn-lfs.huggingface.co` and certain `hf.co` hosts.
- **Reference data updates:** `osv-vulnerabilities.storage.googleapis.com` for the data and
  `api.github.com` for OSV's list of data sources.

These services can see your IP address and which project or dataset you request. Requests identify
the client as `RepoGuard/0.1`. Your system's DNS service also looks up these host names.
Installing RepoGuard downloads its dependencies from the Python package index.

## Security

These protections are designed to reduce risk. They do not guarantee that every threat is caught
or that RepoGuard itself is free of flaws.

- **Non-execution:** RepoGuard is designed to inspect project files statically, reading them only
  as data. It does not run, install, import, evaluate, deserialize, or load project code or
  artifacts, and it does not fetch dependency URLs found in a project. Inspection runs in a
  separate worker process with time and memory limits. The worker is not an operating-system
  sandbox. It runs with the same permissions as your user account, so a flaw in RepoGuard's own
  parsing code would not be contained by the operating system.
- **Local browser access:** The browser interface listens only on `127.0.0.1`. It checks the Host
  and Origin of requests, requires a session secret and cookie, and sends restrictive security
  headers. These protections are aimed mainly at malicious websites open in your browser. They do
  not protect against other software already running on your computer, which can open the local
  page and obtain its session secret.
- **Retrieval restrictions:** Downloads use HTTPS to an allowlist of hosts. Connections to private
  or internal network addresses are blocked, redirects are checked again, and download size and
  time are limited.
- **Archive protections:** GitHub archives are unpacked with limits on size, expansion, and file
  count. Unsafe paths are rejected, links and special files are skipped, and extracted files are
  written without execute permission. Archives found inside a project are not opened.
- **Cleanup:** Downloaded files go into a private temporary folder that is removed when an
  inspection ends or is cancelled. Folders left behind by a crashed run are removed at the start of
  a later inspection.
- **Secret masking:** Secrets that RepoGuard detects are replaced with `********` in reports.
  Secrets it does not recognize may still appear.
- **Cancellation:** Cancelling during inspection stops the worker. While a download is stalled
  waiting for a server, cancellation from the browser can wait for the 20-second request timeout.
  In the command line, Ctrl-C interrupts the inspection.

## Limitations

- RepoGuard only reports what its checks can see. It can miss malware and other threats, and it
  can flag harmless code.
- A NO KNOWN ISSUES DETECTED result is not proof that a project is safe.
- Unsupported formats, skipped files, and incomplete checks mean that content was not inspected.
  They do not mean that content is safe.
- Projects are limited to 80 MiB of downloads and 4,000 files. Hugging Face inspections download at
  most 300 files.
- Git submodules and Git LFS files in GitHub repositories are not downloaded.
- GitHub's downloadable archive can leave out files that a repository marks with `export-ignore`.
  RepoGuard makes one extra GitHub API request for the commit's full file list and compares it
  with the archive. Files left out of the archive are reported as not inspected. If that file
  list cannot be retrieved or is incomplete, the scan is SCAN INCOMPLETE. The extra request
  counts toward GitHub's limit of 60 unauthenticated API requests per hour, so about 20 GitHub
  inspections fit in that limit. This comparison checks file paths only and does not detect
  file contents that the archive changes.
- Binary files, office documents, archives inside a project, and many model and data formats are
  not inspected and make a scan incomplete.
- Images, fonts, audio, and PDFs are checked only for hidden programs, and in Hugging Face
  repositories they are skipped entirely. Only the headers of safetensors files are checked. These
  limits do not by themselves make a scan incomplete.
- RepoGuard connects directly to the internet and does not use proxy settings.
- GitHub and Hugging Face may limit how many requests you can make.

## Attribution

RepoGuard downloads reference data from [OSV](https://osv.dev), which aggregates records from the
sources below. RepoGuard does not bundle this data. When you update, it reformats the records and
keeps only the fields used for inspection. Records from sources whose licenses RepoGuard has not
reviewed are left out. Reports include the notices for the sources they used.

- [GitHub Advisory Database](https://github.com/advisories), GitHub, Inc., licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- [Python Packaging Advisory Database](https://github.com/pypa/advisory-database), PyPA, licensed
  under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- [RustSec Advisory Database](https://github.com/rustsec/advisory-db), dedicated to the public
  domain under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/). Content adapted from
  the GitHub Advisory Database is licensed under CC BY 4.0, and findings from those records link
  to the related advisories.
- [EEF CNA](https://cna.erlef.org/data-licensing), Erlang Ecosystem Foundation, licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages), licensed under the
  [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0).

These projects do not endorse RepoGuard.

## License

RepoGuard is released under the MIT License. See [LICENSE](LICENSE).

Copyright (c) 2026 Sean Colleen
