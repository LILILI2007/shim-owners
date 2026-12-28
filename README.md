# Shim Owners

Which installed package provides a command in node_modules/.bin?
Two dependencies can declare the same executable. On Windows a command
named pilot.cmd can even overlap a generated launcher for pilot. Inspect
each launcher and compare its target with the packages that claim it.

## Quick start

Download and extract the release source ZIP. Copy `shim_owners.py` anywhere.
Use Python 3.9+ with no third-party dependencies. Point -C at a trusted
project with an existing npm installation. The project should contain
node_modules directly. For example, to inspect an installed eslint:

```sh
python shim_owners.py -C ./my-project eslint
python shim_owners.py -C ./my-project eslint --json
```

Pass the bin command name from package.json or use --all. Platform defaults to the
host. Use `--platform windows` for npm shell, CMD and PowerShell wrappers,
or `--platform posix` for symbolic links. This reads the selected directory
without running npm, packages or launchers.

## Check which package a workspace expects

Two workspaces can expect different providers of the same hoisted command
([npm #9712](https://github.com/npm/cli/issues/9712)). For example, if
team-b depends on tool-b, check the shared root launchers after npm ci:

```sh
python shim_owners.py -C . sample-cli --expect-provider tool-b --json
```

Use the installed directory name, including any scope or alias. Point -C
at the installation level you want to inspect. Check a workspace with its
own node_modules separately. This does not simulate npm exec or PATH lookup.

Each row includes expected_provider. A unique match to a different package
or command adds provider-mismatch. If a launcher is missing or has no
unique match, provider-unverified appears instead. The check compares
declarations and wrapper references, not the contents of the target script.
Other findings still cause exit 1, including a collision even when the
current launcher points to the expected provider. Use with one installed
command only.

## Trace nested workspace launchers

If a workspace has its own node_modules, check the nearest launcher at
each filename from that directory up to the project root.

```sh
python shim_owners.py -C . sample-cli --from-workspace apps/team-b --expect-provider tool-b
python shim_owners.py -C . sample-cli --from-workspace apps/team-b --json
```

Pass an existing project-relative directory without parent traversals.
The folder need not be registered in package.json. The search checks
node_modules/.bin in that directory and every ancestor through -C.
It uses the first entry for each launcher name even when broken or
unrecognized. An outer launcher alone is normal for a hoisted install.

Each row adds selected_level and shadowed_levels relative to -C. Claims
and issues describe the selected installation level. A null selection
means the launcher is missing at every level. In that case any claims
come from the nearest level declaring that filename. A split-level
issue flags Windows launcher names selected from different levels.

For example, in an offline nested npm 11.16.0 install on Windows,
npm run used the workspace provider. Removing only the workspace CMD
wrapper in the test fixture caused npm run to use the root provider
while the bare and PowerShell wrappers still pointed to the local one.

This is a bounded file search. Shell aliases, executable permissions,
PATH outside the project, extension precedence and npm exec selection
can change what runs. The command checks declarations at each existing
level, so malformed installation metadata can stop the scan even if a
nearer launcher exists.


## Predict conflicts before installing

Use an existing npm package-lock.json (version 2 or 3) without
node_modules. For example, run both checks on a proposed dependency update.

```sh
python shim_owners.py -C ./my-project --lockfile --platform windows --json
python shim_owners.py -C ./my-project --lockfile --platform posix
```

This mode reads normalized bin maps for packages directly under the root
node_modules, including scoped packages and links with an entry in the
same lockfile. It groups potential launcher names, including Windows
wrapper suffixes. See [npm #6152](https://github.com/npm/cli/issues/6152)
for an example of competing providers.

Only collisions appear. JSON rows contain launcher, claims and issues.
Exit 0 means no collisions found, 1 means potential collisions and 2
means input or usage error. Choose one of --lockfile, --all or a command.
By default, predictions include dev and optional packages. To model a
production install, match the explicit omit flags passed to npm.

```sh
python shim_owners.py -C ./my-project --lockfile --omit=dev --omit=optional
```

Each flag excludes root records marked with that flag in the
[npm lockfile](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/).
Records marked only devOptional are excluded when both flags are given.
The filter uses the installed slot's own flags before resolving links.
It does not evaluate npm configuration, NODE_ENV, OS or CPU constraints.
Nested installations, absent bin metadata and
installation scripts are outside scope. Use --all after installation to
check which targets actually own the launchers.

## Audit every launcher

Run `python shim_owners.py -C ./my-project --all --json` after installation.
This reads manifests once and compares all declared launcher filenames
with all entries in the selected .bin directory. It can catch leftovers
even when the package has disappeared. Undeclared entries may also be
intentional local helpers. Review them before changing the installation.

Batch rows are sorted by platform filename key. Each key appears once,
even when one package's CMD wrapper overlaps another's bare command.
With no declarations and no launchers, the result is an empty list and
exit 0. A missing node_modules directory is an input error. Choose either
a single command or --all.

## Interpreting a conflict

For example, two packages both declaring pilot might yield this line group
for the CMD wrapper:

```text
'pilot.cmd' collision
  matches 'pilot' -> 'first/cli.js'
  claims 'pilot' -> 'second/cli.js'
```

The wrapper references first/cli.js. Check the other rows too; different
shells may have different matches. Review the dependencies that installed
these packages with npm explain. Remove an unnecessary provider or invoke
the intended package's documented entry point explicitly. Recheck after
a clean installation.

Exit 0 means each launcher has a unique matching declaration and its target
file exists. Exit 1 means findings. Exit 2 means an invocation or input
error. Single-command JSON is a list ordered by launcher (bare, .cmd, .ps1 on Windows).
Each row contains launcher, claims, matches, missing (declarations with
missing targets), and issues. Declarations give the installed package
directory, command and target relative to node_modules.

* collision means multiple declarations claim one physical filename.
* undeclared means no declaration for the requested command, or in batch
  mode an installed entry with no matching declaration.
* missing-launcher or missing-target means an expected file is absent.
* directory-target means a launcher points to a directory. The optional
  directories array identifies the affected declarations.
* unresolved means a present launcher lacks a unique recognizable match.

## Packages using directories.bin

When package.json declares directories.bin without an explicit bin field,
npm expands the directory at install time. Shim Owners reads the resulting
bin map from node_modules/.package-lock.json, including local package links.
This avoids guessing which nested or hidden files npm included. A missing
lock or mapping, or a target outside the declared directory, is an input
error even for a single-command check. An outdated lock can still give
stale results. Use a fresh npm install. Explicit bin declarations work
without any lockfile.

## Scope and tests

Checks one installation level including scoped packages and aliases.
Nested dependencies have their own .bin directories. Scans package.json
bin strings and maps with package-relative targets. Folders without a
manifest are skipped. Parent traversal in bin declarations is unsupported.
Use a stable, trusted installation: package directories can themselves be
links. Windows comparison uses Unicode case folding. Filesystem lookup
still uses the host. Windows wrapper recognition looks for quoted npm
relative target references in files up to 64 KiB. Custom wrappers can
produce false matches or unresolved results. Symlink matching is lexical.
This does not prove what code executes, inspect PATH, predict npx downloads,
or model other package managers.

Run `python -m unittest -v` from the extracted directory. Tested on Windows
with Python 3.9 and 3.14 and local npm 11.16.0 installations. POSIX link
reading is simulated in the tests. MIT license.
