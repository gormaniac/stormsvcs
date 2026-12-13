# Internals

## Source layout

| Path | What |
| --- | --- |
| {src}`svcs/yarastorm/src/yarastorm/__init__.py` | `__version__` and `YaraSvc` export |
| {src}`svcs/yarastorm/src/yarastorm/__main__.py` | `python -m yarastorm <dirn>` runs `YaraSvc.execmain()` |
| {src}`svcs/yarastorm/src/yarastorm/defs.py` | Package constants, the `SlibYaraPkg` `StormPkg`, `PKGDEFS` |
| {src}`svcs/yarastorm/src/yarastorm/api.py` | `YaraApi`, the Telepath API |
| {src}`svcs/yarastorm/src/yarastorm/svc.py` | `YaraSvc` (the Cell), `YaraRules` (rule storage), `isRuleId()`, result types |
| {src}`svcs/yarastorm/src/yarastorm/pkgproto/` | The `slib.yara` Storm package: `slib.yara.yaml`, `storm/commands/*.storm`, `storm/modules/*.storm`, `README.md` |
| {src}`svcs/yarastorm/tests/test_yarastorm.py` | Tests |

## defs.py

| Name | Value |
| --- | --- |
| `SVC_NAME` | `slib.yara` (service and package name) |
| `SVC_VER` | `__version__` |
| `SVC_GUID` | `12bc0c8c1a37a29808d97972875d3913` (`meta:source` guid) |
| `ADMIN_PERM` | `("slib", "yara", "admin")` |
| `SVC_EVTS` | the `add` event Storm that creates the `meta:source` |
| `SlibYaraPkg` | `StormPkg` subclass with `proto_name = "slib.yara"` |
| `PKGDEFS` | `(SlibYaraPkg().asdict(),)` |

`SlibYaraPkg()` loads `pkgproto/slib.yara.yaml` with Synapse's `genpkg` loader at import time
(`genopts.dotstorm: true` pulls in the `.storm` files, `docs` pulls in `README.md`) and syntax
checks all of the Storm. A Storm syntax error therefore fails at import, before the service
starts.

## svc.py

### Constants and types

- `RULE_FORM = "it:app:yara:rule"`.
- `AXON_TIMEOUT = 10`: seconds to wait for the Axon Telepath connection per scan.
- `FETCH_TIMEOUT = 300`: the default `fetch_timeout`.
- `SCAN_TIMEOUT = 60`: the default `scan_timeout`.
- `ruleDirPath(dirn, rule_dir)`: the absolute rule directory. Raises `BadConfValu` for an empty,
  absolute (or `~`) `rule_dir`, or one with a `..` component, then joins the remaining components
  with `stormlibpp.svc.safeJoin()`, which also refuses a path that resolves (through symlinks)
  outside `dirn`.
- `FetchTimeout`: raised by `_getBytes` when the pull takes longer than `fetch_timeout`.
- `scanBytes(rules, byts, timeout)`: scans with a new `yara_x.Scanner(rules)` after
  `set_timeout(timeout)`, and returns `bool(results.matching_rules)`. A new scanner per call is
  what makes it safe to run in a worker thread. Raises `yara_x.TimeoutError` on a timeout.
- `isRuleId(rule_id)`: `True` only for a `str` that passes `synapse.common.isguid()`. Rule IDs
  are file names, so this is what stops path traversal (`../x`, `/etc/passwd`, ...).
- `YaraMatch` (`TypedDict`): `rule: str`, `sha256: str`, `matched: bool`.
- `MatchRetn(TelepathRetn)`: `data: YaraMatch | None`.

### YaraRules

Rule storage. `YaraRules(ruledir)` creates `ruledir` (`os.makedirs(exist_ok=True)`) and loads it.
The files on disk are the source of truth; the in-memory dicts are a cache of them that `load()`
refreshes.

| Member | Behaviour |
| --- | --- |
| `rules: dict[str, yara_x.Rules]` | The loaded rules, keyed by guid. Scans iterate this dict. |
| `bad: dict[str, str]` | Rule files that couldn't be deserialized, guid to error. Scans report each one. |
| `_stats` | The `(st_mtime_ns, st_size)` of each rule file when it was last read, loaded or not. |
| `load()` | Lists `ruledir` (a missing directory reads as empty), keeping regular files with a guid name. Forgets rules whose file is gone, and `load_rule()`s each file whose stat differs from `_stats` (new or changed). So an unchanged file isn't re-read, and an unreadable one is only logged once. Called by `__init__`, and by `matchFile`, `listRules` and `getRuleCount` on every call. |
| `load_rule(rpath)` | `yara_x.Rules.deserialize_from()`; stored under the file's basename, and its stat in `_stats`. A missing file is forgotten. Any other error is logged as `Skipping unreadable compiled Yara rule <path>: <error>` (WARNING), recorded in `bad`, and drops any previously loaded copy. |
| `get(rule_id)` | `None` for a non-guid; otherwise loads from disk on demand if not in memory and the file changed since it was last read, and returns the rule or `None`. Never raises. |
| `add(rule_id, compiled)` | `BadArg` for a non-guid. Serializes to a `mkstemp(prefix=".tmp-")` file in `ruledir`, then `os.replace()`s it over `ruledir/<guid>`, so a crash can't leave a partial rule (and `.tmp-*` names are never loaded as rules). The temp file is removed on any failure. Clears the rule from `bad`. |
| `remove(rule_id)` | `BadArg` for a non-guid. Forgets the rule (`rules`, `bad`, `_stats`) and deletes the file; returns whether it existed in any of them or on disk. |

On-disk format: one file per rule, the Yara-X serialized form of the compiled `:text`. There is
no index or metadata file; the file name is the only link to the Cortex node.

### YaraSvc

`YaraSvc(s_cell.Cell)`, `cellapi = YaraApi`. `confdefs` are documented in
[Deployment](deployment.md#cell-configuration).

`__anit__`:

1. Reads `axon_url` into `self.axonurl`, `max_size` into `self.maxsize`, `scan_timeout`
   into `self.scantimeout`, and `fetch_timeout` into `self.fetchtimeout`.
2. `self.rules = YaraRules(ruleDirPath(self.dirn, rule_dir))`, so a `rule_dir` outside `dirn`
   stops the cell from starting.
3. With `axon_url`: one long-lived `synapse.telepath.Client` (`self.axon`), which reconnects on
   its own, torn down with the cell (`onfini`). Without it: logs
   `The yarastorm service has no axon_url configured, slib.yara.scan will not be able to scan
   files.` at WARNING.

There are no background tasks, loops, slabs, or Axon writes.

`_getBytes(sha256)`:

1. `BadArg` if there's no Axon client, or `sha256` isn't a 64 character hex string.
2. `await self.axon.proxy(timeout=AXON_TIMEOUT)`; a `TimeoutError` propagates.
3. Steps 3 and 4 run in `_download()`, under `asyncio.wait_for(..., fetch_timeout)`; a timeout
   raises `FetchTimeout`. With `max_size` set: `axon.size()` first. `None` (missing) returns `None`; a size over the
   limit raises `BadArg`. Without `max_size` there's no size call.
4. Reads the whole file with `axon.get()` into memory and joins the chunks. `NoSuchFile` or zero
   chunks (an empty file) returns `None`.

The whole file is held in memory for the scan, so `max_size` is effectively the per-scan memory
bound.

`matchFile(sha256)`: maps `_getBytes` errors to one file-level `MatchRetn`
(`FetchTimeout` -> `Pulling file:bytes:sha256=<sha256> from the Axon took longer than <n>
seconds (fetch_timeout).`, `TimeoutError` -> `Unable to connect to the Axon within 10 seconds.`, `SynErr` -> its `mesg`,
anything else -> `Unable to read the file from the Axon: <error>`; `CancelledError` is
re-raised), and `None` to `Bytes for file:bytes:sha256=<sha256> are not in the Axon.`. It then
calls `self.rules.load()` (on the event loop), yields a `Couldn't load ...` result for each entry
in `rules.bad`, and iterates a snapshot (`list(self.rules.rules.items())`) of the loaded rules,
running `scanBytes(rule, file_bytes, scan_timeout)` for each in the default thread executor
(`synapse.lib.coro.executor`), so the event loop isn't blocked. A `yara_x.TimeoutError` becomes
`Scanning with ... timed out after <n> seconds (scan_timeout).`, any other exception
`Error scanning with ...: <error>`. Each rule is a separately compiled `yara_x.Rules`, so a file
is scanned once per enabled rule node.

`compileRule()`, `removeRule()`, `listRules()`, `getRuleCount()`: see [API](api.md#telepath-api).
`compileRule` unpacks the node with `stormlibpp.node.StormNode.unpack()`; a missing prop reads
as `None`, which is how a rule without `:text` is detected.

## api.py

`YaraApi._denied()` checks `self.user.allowed(("slib", "yara", "admin"))` (the Telepath session's
service user) and returns the failure `BoolRetn`, or `None`. `compileRule` calls it only when
`check` is false; `removeRule` always. The other methods delegate directly. Because `YaraApi`
subclasses `RetnApi`, each public coroutine/generator it defines is wrapped by `_guard()`, so a
raised exception becomes a `status=False` return (see
[StormLib++](https://docs.gormo.co/stormlibpp/)). `_retnRedact()` isn't overridden; there are no
secrets in the service's messages.

## Upstream

The only "upstream" is the Axon, over Telepath:

| Call | When |
| --- | --- |
| `Client.proxy(timeout=10)` | every `matchFile` |
| `axon.size(sha256 bytes)` | every `matchFile`, only when `max_size` is set |
| `axon.get(sha256 bytes)` | every `matchFile` that passes the size check |

There are no retries (beyond the client's own reconnect), no pagination, no caching of file
bytes, and no rate limits. Authentication is whatever is in `axon_url`.

## Storm package

`slib.yara.yaml`:

- `name: slib.yara`, `guid: f418c8589b13201801b9a4bf2b4f7842`, `version` (matches the service),
  `synapse_version: ">=2.248.0,<3.0.0"`.
- `perms`: one, `slib.yara.admin` with `gate: cortex`.
- `modules`: `slib.yara.lib`, `slib.yara.ingest`. No `onload`, no `configvars`.
- `commands`: `slib.yara.scan` (`cmdinputs: file:bytes`), `slib.yara.check`, `slib.yara.enable`,
  `slib.yara.disable` (`cmdinputs: it:app:yara:rule`), `slib.yara.sync` (none). No `cmdargs`.
- `docs`: the package's `README.md`, a copy of the service README (a test enforces they match).

Command structure: each command has an `init` block that imports `slib.yara.lib` (and
`slib.yara.ingest` for scan), and the admin commands evaluate
`$lib.auth.users.get().allowed(slib.yara.admin)` once there. The node body then
`switch`es on `$node.form()` and warns on unsupported forms. `slib.yara.sync` does all of its work
in `init`.

Permission enforcement happens twice for rule changes: in Storm (`slib.yara.admin` on the Cortex
user, warn in commands, `AuthDeny` in `slib.yara.lib`) and in the service (`slib.yara.admin` on
the service user, `status=False`).

## Tests

```bash
cd svcs/yarastorm && uv run pytest
```

`tests/conftest.py` loads the `stormlibpp.testing` plugin, which fails any test that triggers a
Synapse deprecation; `pyproject.toml` also turns `DeprecationWarning`s from `yarastorm` into
errors. See {doc}`/dev/testing`.

There are no fakes and no live tests: the upstream is a real Axon from Synapse's
`getTestAxon()`, filled with `axon.put()`, and the Cortex/service pair comes from
`getTestCoreProxSvc(YaraSvc, ssvc_conf=...)`. What's covered:

| Area | Tests |
| --- | --- |
| Packaging | README copies match, versions match in all four places (`assertVersionsMatch`), `python -m yarastorm --help` starts (`assertMainHelp`), package loads, commands and modules exist, `cmdinputs` forms exist, `$srcguid` equals `SVC_GUID`, `add` event creates the `meta:source` |
| Commands | check / enable / disable / sync / scan happy paths and wrong-form warnings; `$lib.debug` output; sync counts (`1 compiled, 1 removed, 1 failed`) and `:text` pickup; scanning a `guid:` `file:bytes`; missing `:sha256` |
| Errors | missing / empty file, a rule file corrupted after startup (warned per scan, logged once, listed, removed by sync), no `axon_url`, unreachable Axon (patched `AXON_TIMEOUT`), a hung download (patched `_download`, `fetch_timeout`), `rule_dir` outside `dirn` (absolute, `..`, symlink), bad sha256, `max_size` exceeded, scan timeout and scan errors (patched `scanBytes`), failed rule count in `slib.yara.scan`, failed `listRules` in `slib.yara.sync`, unexpected exceptions through `RetnApi` |
| Permissions | Cortex user without `slib.yara.admin` (warnings, `AuthDeny` from the module), service user without `slib.yara.admin` (`compileRule`/`removeRule` denied, check and reads allowed), the exact node permissions `slib.yara.scan` needs |
| Model | match `:version` from the rule's `:version`, unset without one |
| Storage | persistence across `YaraRules` instances, atomic write, on-demand load, rule files added / replaced / removed on disk after startup (scanned, listed, counted), corrupt / non-guid / sub-directory files skipped, unreadable files logged once and reloaded when fixed, missing `rule_dir`, path traversal refused, service starts with a corrupt rule file |

CI also runs the tests inside the test image built from the production image, and Synapse's
Storm linter over `src/`; see {doc}`/dev/ci` and {doc}`/dev/contract`.
