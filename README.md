Join to report and get updates of atas patches https://discord.gg/cmB8nTAMaR

# ATAS Patcher

## Quick Start

You do not need to find method addresses or edit the DLLs manually. The script
locates the required methods and creates patched copies for you.

### Requirements

- Windows with PowerShell available.
- Python 3.10 or newer, with either `py` or `python` available in `PATH`.
- ATAS X installed and fully closed before running the launcher.
- Administrator access, so the installed DLLs can be backed up and replaced.
- `ATAS-Patcher.bat`, `patch_atas.py`, and `dotnet_method_map.py` kept in the
  same folder.

The automatic launcher reads the original DLLs from the ATAS X installation,
so the DLLs do not need to be copied beside the launcher. For manual mode, the
original `OFT.Platform.Core.dll` and `OFT.Core.dll` must be available as
described below.

### Automatic patching (recommended)

Double-click `ATAS-Patcher.bat`, or run it from PowerShell:

```powershell
.\ATAS-Patcher.bat
```

The launcher uses `C:\Program Files\ATAS X` by default. If ATAS X is installed
somewhere else, set `ATAS_TARGET_DIR` before running it:

```powershell
$env:ATAS_TARGET_DIR = 'D:\Apps\ATAS X'
.\ATAS-Patcher.bat
```

It checks that ATAS X is closed, creates a timestamped backup, builds and
validates both patched DLLs in a temporary folder, installs them, and restores
the backups if a step fails.

Keep the backup folder until you have confirmed that the patched build works.
In manual mode, `patch_atas.py` writes new `.patched.dll` files and does not
replace the originals.

### Manual patching

Open PowerShell in this folder and run:

```powershell
py .\patch_atas.py
py .\patch_atas.py .\OFT.Core.dll
```

If your system uses `python` instead of `py`, run:

```powershell
python .\patch_atas.py
python .\patch_atas.py .\OFT.Core.dll
```

The commands create:

- `OFT.Platform.Core.patched.dll`
- `OFT.Core.patched.dll`

Both patched DLLs are required. Use the generated copies, rename them to their
original names, and replace the corresponding challenge DLLs.

### How to recognize success

For the current original `OFT.Platform.Core.dll`, the expected summary is:

```text
Summary: 0 already patched, 29 to patch, 0 need attention.
```

For an original `OFT.Core.dll`, the expected summary is:

```text
Summary: 0 already patched, 4 to patch, 0 need attention.
```

The script then prints the path of the patched DLL it wrote. If it says
`Output already up to date`, the existing output already contains the same
patches and does not need to be rewritten.

### Check without creating a file

Use `--dry-run` to inspect a DLL without changing or writing anything:

```powershell
py .\patch_atas.py .\OFT.Platform.Core.dll --dry-run
py .\patch_atas.py .\OFT.Core.dll --dry-run
```

To verify generated copies, run:

```powershell
py .\patch_atas.py .\OFT.Platform.Core.patched.dll --dry-run
py .\patch_atas.py .\OFT.Core.patched.dll --dry-run
```

The expected summaries are:

```text
Summary: 30 already patched, 0 to patch, 0 need attention.
Summary: 4 already patched, 0 to patch, 0 need attention.
```

## Common Problems

### `py` is not recognized

Install Python 3 or replace `py` with `python` in the commands.

### Input file not found

Make sure the two original DLLs are beside `patch_atas.py`, or provide the full
path to the input file.

### Metadata, signature, or relative-target error

The binary changed enough that one of the patcher's safety checks no
longer matches. The script stops before writing an output rather than guessing
and modifying the wrong method. The affected target must be reviewed and the
corresponding patch specification updated.

### `need attention` is not zero

Do not use that output. A method contains bytes that are neither the expected
original code nor the expected patch. Restore the original DLL and
try again, or inspect the reported method.

## Workspace Files

- `patch_atas.py` — resolves targets, validates method bodies, and writes the
  patched DLL.
- `ATAS-Patcher.bat` — checks the installation, creates backups, and installs
  validated patched DLLs.
- `dotnet_method_map.py` — read-only .NET metadata inspection helper used for
  diagnostics.
- `OFT.Platform.Core.dll` — original platform assembly.
- `OFT.Platform.Core.patched.dll` — generated patched platform assembly.
- `OFT.Core.dll` — original core assembly.
- `OFT.Core.patched.dll` — generated patched core assembly.

---

# Technical Reference

## Input and output selection

With no input argument, `patch_atas.py` reads `OFT.Platform.Core.dll` beside
the script and writes `OFT.Platform.Core.patched.dll`.

Explicit input and output paths are also supported:

```powershell
py .\patch_atas.py .\OFT.Platform.Core.dll `
  --output .\OFT.Platform.Core.patched.dll

py .\patch_atas.py .\OFT.Core.dll `
  --output .\OFT.Core.patched.dll
```

The alternative `--input` form is equivalent:

```powershell
py .\patch_atas.py --input .\OFT.Platform.Core.dll --dry-run
```

Run `py .\patch_atas.py --help` for the complete command-line reference.

## Target resolution and validation

The patcher parses the PE and CLI metadata directly. It does not load or
execute either assembly and has no third-party Python dependencies.

Most targets are resolved by a stable `TypeDef::MethodDef` pair. A small number
of obfuscated compiler-generated helpers are resolved by their position relative
to a stable neighboring method. Before accepting a relative target, the patcher
checks its declaring type, obfuscated-name form, parameter count, and return
type.

This design avoids hard-coded RVAs, metadata tokens, method sizes, and IL
prefixes. Ordinary relocation and token renumbering therefore do not require a
manual update. If a structural relationship changes, resolution fails closed
before any output is written.

## Patch behavior

The useful logic is split between `OFT.Platform.Core.dll` and `OFT.Core.dll`,
which is why both generated files are required.

The platform patches make the treat restricted functionality as
available:

- feature checks return allowed;
- limit-query helpers report no limit;
- paywall and license-expired UI helpers return false;
- authorization checks return true;
- the central account-feature check returns true and the local account class is
  treated as `Live`;
- full-license state returns true and account-expiration checks return false;
- connector feature and category-limit checks allow access;
- provider-list checks allow server-backed connectors;
- the connector-limited popup completes without being displayed;
- AI-agent market-data policy results report `IsAllowed = true` while retaining
  source name, source type, and delay metadata;
- the default-aware request corrector does not insert a fallback history limit;
- Replay uses the unrestricted Live history tier and accepts up to
  `Int64.MaxValue` selected instruments;
- watchlists accept up to `Int32.MaxValue` instruments.

The core patches enable every feature queried through `AuthClient.CheckFeature`,
classify the local account as Live, and make the final request-limit fallback
report no limit instead of trimming real-time chart history.

These changes remove client-side challenge restrictions. They cannot create
market data that a connected source does not provide, synthesize missing
server configuration, or override a disconnected connector.

The patcher also leaves the connector-selection predicate unchanged. It does
not enumerate every server description or turn on auto-connect for existing
settings. It also disables ATAS's startup-only automatic connection seeding, so
the patch grants access without recreating deleted connector settings. Explicit
connection creation and connection flows remain available.

## ReadyToRun handling

Both assemblies contain a ReadyToRun managed native header. If it remains
active, .NET may execute precompiled native bodies instead of the modified IL.
The patcher clears the managed native header in each generated DLL so the
runtime uses the patched method bodies.

The ReadyToRun header counts as one result in each summary. Consequently:

- the current platform assembly reports 29 total patch operations;
- the core assembly reports 4 total patch operations.

## Method-body rewriting

For methods without exception-handler sections, the patcher replaces the IL
body and changes a fat method header's `CodeSize` to the exact replacement
length. This is required for the .NET 10 JIT: leaving the original declared
length after an early `ret`, even with `nop` padding, can produce an
`InvalidProgramException`.

Methods with exception-handler sections retain their original code size so the
section offsets remain valid.

## Inspecting .NET method metadata

`dotnet_method_map.py` resolves MethodDef information without loading the
assembly. To inspect one method:

```powershell
py .\dotnet_method_map.py .\OFT.Platform.Core.dll `
  --symbol "OFT.Platform.ViewModels.Connections.SelectConnectorTypeViewModel::InitializeAsync"
```

The output includes the metadata token, RID, RVA, method-header size, IL code
size, signature blob, and initial IL bytes. Use `--prefix-bytes N` to change the
prefix length or `--json` for machine-readable output.

For multiple symbols, create a text file containing one
`Full.Namespace.Type::Method` per line, then run:

```powershell
py .\dotnet_method_map.py .\OFT.Platform.Core.dll `
  --symbols-file .\methods.txt --json
```

Blank lines and lines beginning with `#` are ignored. A symbols file is only a
diagnostic convenience; normal patching resolves its own target list.

## Reproducible hashes

DLL hashes change whenever it publishes a new build, so this README
does not store fixed values. Calculate the hashes for the exact files in your
workspace with:

```powershell
Get-FileHash -Algorithm SHA256 `
  .\OFT.Platform.Core.dll, `
  .\OFT.Platform.Core.patched.dll, `
  .\OFT.Core.dll, `
  .\OFT.Core.patched.dll
```

Record both original and patched hashes when documenting a solution
so another participant can identify the exact build that was tested.
