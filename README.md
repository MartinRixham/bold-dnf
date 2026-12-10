# Bold DNF (bdnf)

A terminal UI for Fedora's `dnf` package manager, written in Rust with
[ratatui](https://ratatui.rs). A port of [Bold APK](https://github.com/martinrixham/bold-apk) (itself a reimplementation of
[Bold Brew](https://github.com/Valkyrie00/bold-brew)) to dnf.

Requires dnf5 (Fedora 41+): package data comes from `dnf repoquery --queryformat`.

## Usage

```sh
bdnf             # browse all packages
bdnf --version
```

## Keys

| Key | Action |
|-----|--------|
| `/` | Search (name and summary) |
| `↑/↓` `j/k` `PgUp/PgDn` `g/G` | Navigate |
| `Esc` | Clear search / leave search |
| `f` / `o` / `l` | Toggle installed / upgradable / user-installed |
| `m` / `c` | Toggle official Fedora repositories / third-party repositories (COPR, RPM Fusion, ...) |
| `t` | Toggle TUI applications (heuristic: name/summary, plus well-known TUIs) |
| `s` | Cycle sort (None → Size → Name) |
| `i` / `u` / `r` | Install / upgrade / remove selected |
| `Ctrl+U` | Upgrade all |
| `v` | Security scan of the selected installed package (dnf security advisories) |
| `?` | Help |
| `q` / `Ctrl+C` | Quit |

Table type tags: `[F]` fedora, `[U]` updates, `[T]` updates-testing, `[O]` other repository,
`[L]` installed locally but not available from any enabled repository.

"User-installed" is dnf's install reason `User`, `External User` or `Group` (what
`dnf repoquery --userinstalled` lists). Dependencies of the selected package are looked up
on demand with `dnf repoquery --providers-of=requires`.

The vulnerability scan uses the repositories' updateinfo metadata
(`dnf advisory info --security`): any security advisory shipping a newer build of the
installed package is reported, with CVE ids taken from the advisory's references.

## Privileges

Read-only queries run as the current user, using dnf's metadata cache (`-C`) when possible.
Package operations run as root when bdnf is run as root. Otherwise bdnf uses `sudo`
(preferred) or `doas`:

* if the tool can run without a password (`NOPASSWD`, cached sudo credentials, doas `nopass`/`persist`),
  output streams into the Output panel;
* otherwise the TUI is suspended and the command runs in the terminal so you can enter your
  password, then you return to bdnf.

The startup `dnf makecache --refresh` only runs when no password is required.

## Development

Built test-first; all logic lives in the library crate and is unit tested, `main.rs` is
thin I/O wiring.

```sh
cargo test             # unit tests + integration tests against the local dnf5
cargo build --release  # target/release/bdnf
```

| Module | Responsibility |
|--------|----------------|
| `version` | rpm version comparison (`rpmvercmp`), EVR and NEVRA parsing |
| `models` | `Package`, `Repo`, `Filter`, `SortMode` |
| `catalog` | parse `dnf repoquery` output, merge available/installed/upgradable |
| `tui` | heuristic detection of terminal UI applications |
| `advisory` | dnf security advisory parsing and matching |
| `exec` | capture / line-streaming process execution |
| `dnf` | privilege escalation, operations → dnf argv, catalog/dependency/advisory queries |
| `app` | pure state machine: keys and events → state + `Command`s |
| `runtime` | executes package operations |
| `ui` | ratatui rendering (tested with `TestBackend`) |
| `cli` | argument parsing |
