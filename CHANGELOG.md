# Changelog
## [Unreleased]

## [1.4.16] - 2027-01-02

### Fixed
- **Release provenance verifies with `slsa-verifier` (#1402)** — the SLSA provenance attached to every release up to 1.4.15 does not verify: `slsa-verifier verify-artifact` rejects it with `invalid ref: ... unexpected ref type`, because the release workflow called the provenance generator by commit hash, and `slsa-verifier` accepts provenance only from a generator called by a version tag. The generator is now called as `@v2.1.0`, and the release workflow checks both binaries against the provenance with `slsa-verifier` 2.7.0 before any image tag moves: when the check fails, no image tag moves, and no binary, package or crate is published. Renovate keeps the generator on a version tag. The binaries of earlier releases are unchanged. To check a release from this one on: `slsa-verifier verify-artifact nora-linux-amd64 --provenance-path multiple.intoto.jsonl --source-uri github.com/getnora-io/nora --source-tag <tag>`.

### Security
- **Quarantine records written at the same moment could be lost on restart, and a cached Docker image still in quarantine was then served (GHSA-8m4j-3cm6-q4h2)** — with `curation.quarantine` on, two first-seen records written at once, as concurrent pulls of different artifacts do, could share one line of `quarantine.jsonl`. The next start skipped the line (`Skipping unparsable quarantine entry` … `trailing characters`) and dropped both records from the file. A Docker blob or manifest already in the cache is served when it has no record, so with `enforce` it was served before its quarantine period ended; other formats restarted the period. Each record is now one whole line written one at a time, a record whose write failed is written by a later request, a line holding several records yields all of them, so records joined before the upgrade are kept, and NORA no longer rewrites or removes the file when it cannot read it to the end.
- **An OIDC token without an `aud` claim is refused when the provider has an `audience` (GHSA-hqg7-4hp2-33qm)** — NORA compared the audience only when the token named one, so a token the issuer signed without `aud` passed as if it were meant for NORA, provided its subject matched a role rule. Such a token is now answered as one with a wrong audience is. A provider with `any_audience = true` accepts tokens without `aud` as before. Reported by @Cbdlll.
- **A Maven version deployed to NORA is no longer replaced by an upstream's version of the same coordinates (GHSA-c4c7-92q3-p229)** — once `maven.metadata_ttl` had passed, NORA asked the upstreams again for a deployed SNAPSHOT, and an upstream that had the same group, artifact and version put its files and its `maven-metadata.xml` in place of the deployed ones. A version deployed or imported is now marked as NORA's own before its first file is stored, and no upstream is asked for any file of it: a file it lacks (a sources JAR, say) is answered `404`, where an upstream's was served before. An upstream's answer that was under way when the version was deployed is dropped. A deploy into a version that held only files cached from an upstream removes those files first, the one of the same name included, for which a release was refused with `409` before. While the storage does not answer, NORA cannot tell whose a version is: a Maven file is then answered `503` with `Retry-After`, where the upstream's was served uncached before. The mark outlives retention: a deleted version of yours is `404` and does not come back from an upstream. With an OIDC `namespace_scope`, the `maven-metadata.xml` of a SNAPSHOT version now needs the scope of its artifact, as the version's files do: `com/example/lib` admits it, `com/example/lib/*` no longer does. **Versions stored before this release** are told by their checksums: a version with a file that has all four of `.md5`, `.sha1`, `.sha256` and `.sha512`, as NORA writes them on a deploy, is taken for a deployed one. That misses versions that came in by `nora import`; run the import again with an empty state directory to mark them, or list their groups in `curation.internal_namespaces`. A file an upstream has added to such a version stays in it when it is marked; remove it from the storage if it is not wanted. Run `nora import` for Maven while the server is stopped. **Before a rollback to 1.4.15** remove the Maven upstreams and the Maven retention rules from the configuration: the older version does not read the marks, and may again replace a deployed SNAPSHOT. Reported by @reyyanxahmed.
- **Maven retention no longer deletes a deployed version because a newer one was downloaded from an upstream (GHSA-c4c7-92q3-p229)** — `keep_last` counted the versions deployed to NORA together with the versions cached from an upstream, so with `keep_last = 1` one download of a newer upstream version made the next run delete the deployed one, which no upstream has. Each kind now has its own `keep_last`. For versions stored before this release: one that has a deploy's four checksums is deleted once `keep_last` newer versions deployed with this release are there, and is marked as NORA's own first, so that no upstream's version comes in its place; one of which nothing is known is not deleted by a rule with `keep_last`, and the log names how many there are. Rules with `older_than_days` alone work as before. Reported by @reyyanxahmed.

## [1.4.15] - 2026-12-09

### Added
- **`dotnet nuget push` of a hosted NuGet package (#1210)** — with `nuget.push = true` (`NORA_NUGET_PUSH`, off by default) NORA accepts `PUT /nuget/api/v2/package/`, as `dotnet nuget push` sends it, and names it in the service index as `PackagePublish/2.0.0`. The key of `-k` is read from `X-NuGet-ApiKey` and checked as an API token; without one the answer is 401 with a Basic challenge, so credentials from `nuget.config` work too. A push needs a role that writes, an id NORA already hosts (`nuget.hosted_ids` or an import; a push never makes an id hosted, and an id NORA does not host is refused without asking any upstream), and a namespace scope that holds the id — enforced even where the provider only audits its scope. The id and version are read from the package's `.nuspec`. The first bytes of a version are its bytes for good: the same bytes again answer 200, other bytes 409, and `DELETE`/`POST` answer 405. A push is committed in a task of its own, so a client gone mid-push still finds the version on its repeat. NORA does not start with push on and authentication off (exit 78), and leaves push off, with the reason in the log, on a store whose create-if-absent is not known to hold (anything but the local disk and AWS S3) or that fails the startup probe. `[nuget.push_limits]` bounds a push: `max_size` (250 MiB, 413), `idle_timeout` (30 s) and `deadline` (900 s, 408), `slots` (8 at once, then 503 with `Retry-After`). Every answer the push handler gives is audited; a push that authentication refuses before it (401 without credentials, 403 to a read-only token) is not, as for any other write. With push off nothing changes: the service index and every answer are as before. After a rollback to 1.4.14 or older, versions pushed or imported by this release are not listed or served (the older release does not read their records); they are kept, and an upgrade serves them again as the same bytes.

### Changed
- **An imported NuGet version keeps the bytes it was first stored as (#1210)** — `nora import` now stores a `.nupkg` under a key named by its SHA-256 and records the version in one `version.json`, created only where no record is: a second import of other bytes under the same id and version fails and changes nothing, and one of the same bytes succeeds only after the stored copy is read back whole and made durable. A version stored this way is served only as bytes that hash to its record — a copy damaged on disk answers 500 and sends nothing, whole or ranged — and its `.nuspec` is read from that checked package. NuGet is imported only into a store whose create-if-absent is known to hold, the local disk and AWS S3, and that passes a probe at the start of the run; on any other store the NuGet repository is skipped with the reason in the log and nothing of it is written, and the other formats are imported as before. Versions imported by 1.4.10–1.4.12 are still served from where they are. A local storage directory the server creates is now made durably, with the names of the directories above it.

### Fixed
- **An upstream `429` on a cold NuGet, DEB or RPM download is answered `429`, not `404` (#1325)** — a NuGet `.nupkg` or `.nuspec`, or a DEB or RPM file of a pull-through repo, that NORA holds no copy of is now answered `429` with `Retry-After` when the upstream answers `429 Too Many Requests`, instead of `404`. `dotnet restore` and apt retry a `429` and fail at once on a `404`; dnf names the rate limit instead of a missing file. The upstream is not asked again until its window ends — for NuGet the registration read for a release date included — and a stored copy, or a stale DEB or RPM metadata copy, is still served. The window is each DEB or RPM pull-through repo's own upstream's, so a rate limit on one repo's mirror does not answer for the other repos of the format. `nuget.upstream_429_retryable`, `deb.upstream_429_retryable` and `rpm.upstream_429_retryable` set to `false` (`NORA_NUGET_UPSTREAM_429_RETRYABLE`, `NORA_DEB_…`, `NORA_RPM_…`) restore the 1.4.14 answers. Other NuGet download failures are still `404`.
- **A cached deb or rpm package without a recorded SHA-256 is served as the bytes the quarantine checked (#1368)** — with `curation.quarantine` on, a package of a proxied deb or rpm repository cached before NORA recorded SHA-256 pins was hashed for the quarantine decision and then opened again, and the second read was served unchecked: if the store returned other bytes on it (the object replaced in between) `GET` delivered them, and if the read broke off `HEAD` had already answered 200 with the size. The second read is now checked against the SHA-256 of the first: `GET` cuts the body on a mismatch or a broken read, and `HEAD` answers 404, as it does for a cached copy that fails its recorded SHA-256.

## [1.4.14] - 2026-12-08

### Fixed
- **An upstream that does not answer a connection attempt no longer holds a cold miss for the whole request timeout (#1361)** — the upstream clients of `nora serve` had no connect timeout, so an attempt whose SYN was lost waited for the format's `proxy_timeout` (30 s by default), and the one retry waited as long again: a cold miss on such a path took about a minute before the client got `502`. A connection to an upstream now has `server.upstream_connect_timeout` seconds (`NORA_UPSTREAM_CONNECT_TIMEOUT`, default 5) to become ready — name lookup, TCP, TLS and the `CONNECT` of an outbound proxy — after which the attempt fails and the retry opens a new one. A response already coming is not cut: once connected, the request has the format's `proxy_timeout` as before. A format whose `proxy_timeout` is shorter ends the attempt at its own timeout first. `0` sets no connect timeout, the previous behaviour. `nora import`, `nora mirror` and the healthcheck keep their own timeouts. Before rolling back to 1.4.13 with `NORA_CONFIG_STRICT` on, move `upstream_connect_timeout` from the config file to the environment: an earlier version refuses keys it does not know.
- **`HEAD` takes the same curation and quarantine decision as `GET` (#1368)** — raw files, Docker blobs and packages of proxied deb and rpm repositories have a `HEAD` handler of their own, and it answered from storage without the checks `GET` makes: for a file or blob `GET` refuses it returned 200 with its size (and for raw its SHA-256 pin as `ETag` and its `Last-Modified`). `HEAD` now gives `GET`'s refusal, with no body and none of the stored file's headers. Raw: a path the blocklist refuses is refused whether or not the file exists, without reading storage; with `min_release_age` set, a file whose date cannot be read is 404 for `GET` as for `HEAD` (before, `GET` served it without checking its age); a `HEAD` curation lets through costs one storage lookup instead of two. Docker blobs: a blob refused by image name, by `name@digest` or by an allowlist integrity hash is refused by `HEAD`; a blob not cached locally, with an upstream configured, gets the integrity refusal `GET` gives before it asks the upstream; a stored copy that cannot be opened is 404, as `GET` finds no copy to serve; one version of the curation rules decides a whole request, so a reload in the middle of a `GET` or `HEAD` does not mix two versions. Proxied deb and rpm packages, with the quarantine on: `HEAD` reads the cached package as `GET` does and gives the same quarantine answer — in `enforce` mode 403 within the cooldown (in `observe` mode both log the hold and serve), including for a package new to this mirror, whose first-seen time is recorded as `GET` records it; a cached copy that fails its integrity check is 404; a path that `GET` refuses as an upstream URL is 400. With the quarantine off, and for hosted repositories, `HEAD` answers as before. The exceptions are those of `GET`: an internal-namespace image or path is served from its local copy and never asked of an upstream, the bypass token opens `HEAD` as it opens `GET` and lifts neither an integrity rule nor the quarantine, and audit mode logs and serves. A `docker push` to an image name curation refuses is now refused too, at the client's `HEAD` probe of each blob, as a pull of that name is; to publish under such a name, allow it with a curation rule. A downgrade brings back the old `HEAD` answers; it does not lift a quarantine the newer version recorded.
- **Raw files: a `Range` request no longer holds the whole file in memory (#1369)** — a ranged read of a pinned raw file read the whole object into memory to check its sha-256 pin and cut the range from that buffer, so one resume of a 1.5 GB download held 1.5 GB for the time of the request. NORA now reads the file once in chunks and hashes it, and in the same pass writes the bytes of the range to a temp file under the storage path. The range is sent from that temp file only after the whole file passed its pin, so the bytes sent are the bytes checked. The temp disk use is at most the size of the range, and the temp file is removed when the response ends. A copy that fails its pin still sends no byte (`500`). A pinned file larger than `raw.max_file_size` now answers a range with `206`; before, the range was ignored and the full file was sent, because the check was buffered. When the temp file cannot be written, the range is not served: the whole file is sent with `200` and its pin check, and an error is logged. Contributed by @jgrund.
- **RPM and Debian proxies: a package is no longer held in memory to read or serve it (#1373)** — a pull-through rpm or deb repository read each stored package whole into memory for every request, and downloaded a missing one into memory twice; parallel requests for one missing package each made their own upstream download. NORA now writes the download to a temp file, hashes it as it comes, stores it with its sha-256 pin, and serves every package as a streamed read that is checked against the pin; parallel requests share one download. If the store refuses the write, the downloaded file is still served and the error is logged. If the temp file cannot be created, the package is streamed from the upstream to the client and not stored, and the error is logged; with digest quarantine on, that request is answered `500`, because the hash is not known before the bytes go out. **Change in behaviour:** a proxied package larger than `rpm.max_file_size` or `deb.max_file_size` (default 1 GiB) is now answered `413` and not stored, where it had no limit before; raise these keys before an upgrade if an upstream has larger packages. A disk error while the download is written to the temp file is now answered `500`, where the package was served from memory before. The temp folder for streamed uploads and downloads moved from `tmp/raw-uploads` to `tmp/streams`. Files left in `tmp/raw-uploads` are no longer removed; delete that folder by hand after the upgrade. Contributed by @jgrund.
- **Local storage: a read during a write returns the pin of the body it read (#1375)** — `LocalStorage::get` read a file and then looked up the key's pin without holding the key's commit lock. A write renames the new body into place before it records the new pin, so a `get` between those steps paired the new body with the old pin and logged `INTEGRITY VIOLATION` for an unchanged body. npm's validator sidecars failed most often, and each failure turned a 304 revalidation into a full packument download. `get` now reads through `open_version`, which `get_reader` and `get_range` have used since #1153. Contributed by @bojanrajkovic.

### Security
- **`serde_json` updated to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650)** — `serde_json` 1.0.151 could skip the nesting limit when it parsed a `Value` from untrusted input, and could take text that is not one JSON value as a `RawValue` from a map. NORA parses `Value` from client and upstream JSON (the npm publish body, a pushed Docker manifest, Composer metadata). The abbreviated npm packument now refuses the raw-value text that 1.0.157 refuses, as the full document does. Contributed by @jgrund.

## [1.4.13] - 2026-12-06

### Security
- **An upstream can no longer send NORA to an internal address (#1379)** — a redirect from an upstream, and a link an upstream lists (a file URL in a PyPI index, a Composer `dist.url`, a Terraform `download_url`, a Hugging Face CDN host, a Docker token realm, an OIDC `jwks_uri` found by discovery), was followed to any address, loopback, private networks and the cloud metadata address included; what came back was cached and served to clients, and a credential for the upstream was sent along on a hop from `https` to `http` on the same host and port. Now every upstream request and every hop of a redirect goes only to globally reachable addresses, by the IANA special-purpose address registries, judged on an IP literal as written and on every address a name resolves to. An inside address is reached only when the operator named it: the origin (scheme, host and port) of an upstream URL in the configuration, an explicit OIDC `issuer` or `jwks_uri`, or an entry of `server.upstream_inside_hosts` (`NORA_UPSTREAM_INSIDE_HOSTS`: origins such as `https://repo.corp:8443`, or CIDRs, which admit IP literals only, never a name). A refused request is answered `502` naming no upstream, logged as a warning with the refused host, and is final: no other mirror, no stale copy, nothing written to the cache, and it does not count against the circuit breaker. Credentials are dropped on every hop that changes the scheme, host or port. An outbound proxy from `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` is resolved once at start and used by its address; an `https://` proxy given by name stops the start with a configuration error (exit code 78) — give an `http://` proxy or the proxy's IP address. Where the proxy resolves destination names itself (an HTTP proxy, `socks5h://`, `socks4a://`), NORA checks IP literals only: filter outbound traffic on the proxy. `server.nat64_prefixes` (`NORA_NAT64_PREFIXES`) names the network's NAT64 prefixes. After upgrading, an inside service reached through an address an upstream gives rather than one in the configuration (a token realm or a service index entry on another host, an identity provider's discovered `jwks_uri`) is refused until its origin is listed in `server.upstream_inside_hosts`. `server.upstream_inside = "allow"` (`NORA_UPSTREAM_INSIDE=allow`) restores the previous behaviour. Files cached before the upgrade are served as they are: the advisory describes how to find and remove what an inside service answered. Before rolling back to 1.4.12, move `upstream_inside_hosts` and `nat64_prefixes` from the config file to the environment: with `NORA_CONFIG_STRICT` an earlier version refuses keys it does not know.

## [1.4.12] - 2026-12-06

### Changed
- **A storage listing that cannot read part of the store fails instead of answering in part (#1378)** — a local listing used to skip a directory it could not read, and a store directory that was missing or a dangling link read as an empty store. Garbage collection could then delete objects of live images whose manifests it could not read, and `nora backup` could replace the last archive with an empty or partial one and report success. Now a listing fails with the directory named in the log and on the command line, also when the store directory goes while it is walked; on S3 and GCS a listing that fails on any page fails the same way. Garbage collection skips the phase it cannot read, exits 1 and reports the pass as incomplete; backup and migrate refuse before writing anything, leaving the previous archive and the destination as they were; retention lists only the registries a rule covers, plans nothing for one whose listing fails and reports it as skipped (`nora retention-plan` and `retention-apply` exit 1). In an npm scope owned by a configured upstream, a package whose published versions cannot be listed is answered 503 (npm retries it): its cached copy is neither served nor fetched again from the owner, and nothing is written to the cache. The server creates its local store directory at start and does not start, naming the path, when it cannot. On a volume mounted directly at the store directory an unreadable `lost+found` now fails backup: move the store into a subdirectory of the volume. Before rolling back to an earlier version, set `NORA_GC_ENABLED=false` and `NORA_RETENTION_ENABLED=false` on every instance (the environment overrides the config file) and do not run `nora gc --apply`, `nora retention-apply --yes`, `nora migrate-docker-keys`, `nora backup` or `nora migrate` with it until the store is readable in full by the service user.

### Fixed
- **Retention no longer deletes a version whose age the store does not report (#1378)** — a failed stat or HEAD of a Docker tag, a Cargo crate, an npm tarball or a Go module file read as an age of 0, so a storage error made the newest version look like the oldest one and `keep_last` or `older_than_days` deleted it; on S3 one failed HEAD was enough. Now a Docker, Cargo, npm or Go version is dated only when every key listed for it answers (an npm tarball with its checksum, version document and provenance record; a Go `.info`, `.mod` and `.zip`, old `_at_v/` copies included), read as exactly the listed object; an answer without `Last-Modified` is no age. A version of unknown age is kept by that pass, takes no `keep_last` place, and is reported: `nora retention-plan` and `retention-apply` print how many versions and registries were skipped and why, and exit 1; the scheduler logs the pass as incomplete. Versions of one age whose names compare equal are ordered by name and key, so `keep_last` keeps the same one on every run. "Kept" holds for the retention pass only: a garbage collection pass in the same cycle judges files by its own rules. The note about registries without a rule now names the enabled ones from the config instead of listing them. Before rolling back to an earlier version, set `NORA_RETENTION_ENABLED=false` on every instance and do not run `nora retention-apply --yes` with it: earlier versions treat an unreadable age as the oldest one.
- **NuGet: a package's id and version are the ones NuGet reads (#1210)** — `nora import` stored a .nupkg under the id and version it read from the manifest by collecting fields from every `metadata` element and taking any root entry without a `/` as the manifest, while NuGet reads the first `metadata`, in the namespace an unprefixed name has there, and treats `\` as a separator and `%XX` as escaped in entry names. A package with two `metadata` elements, an `id` in another namespace or a manifest named `sub\x.nuspec` could be stored under one name and installed as another. Such a package is now refused with the reason; so is an archive whose central directory does not end at its end record or holds other than the entries it counts, and a manifest with a DTD or markup inside `id` or `version`. A package `nuget pack` or `dotnet pack` builds is not affected; what NuGet.Packaging 5.11–7.0 reads from each case is recorded in `nora-registry/testdata/nuget/identity`.
- **NuGet search: an internal name anywhere in `q` stays local (#1330)** — search and autocomplete compared the whole `q` with `curation.internal_namespaces`, `nuget.hosted_ids` and the hosted ids, so a query that named an internal package by a field (`packageid:corp.lib`, `id:corp.lib`), in quotes or among other words was sent to the search host. Every part of `q` that could be a package id is now checked, and such a query is answered from NORA's own records; an autocomplete `id` that is not shaped as a package id is not sent either. A query that mixes public words with an internal name (`json corp.lib`) now gets local results only. A local search reads a leading `packageid:` or `id:` as the id it names.

## [1.4.11] - 2026-11-30

### Changed
- **A PyPI upload makes the project NORA's own** — as `nora import` already did: once a project has been uploaded, the upstream's versions under its name are no longer listed or fetched, and its index lists only the files uploaded to NORA. To keep serving an upstream's versions of a name, do not upload under that name. See Security.

### Fixed
- **PyPI: a cached index and a cached download answer within `pypi.cached_index_wait` when the upstream is silent (#1356)** — with an upstream that did not answer, `/simple/<name>/` waited for it twice (`proxy_timeout` and a retry, about 61 s with the default 30 s) before serving the files NORA holds, so `uv sync` (30 s) and pip (15 s) gave up although the packages were cached; a download of a cached file with `server.trust_upstream_dates = true` waited the same for the dates. When the request has files of its own to answer with, every upstream is now asked at once and once, and the request waits for them at most `pypi.cached_index_wait` (`NORA_PYPI_CACHED_INDEX_WAIT`, default 10 s, never more than `proxy_timeout`); a silent mirror no longer holds back one that answers, and a dates map is stored only when every upstream answered. Without a local copy the upstreams are asked as before.

### Security
- **A Maven artifact that failed its integrity check was replaced by the upstream's bytes (GHSA-x5jx-6r5j-hjj9)** — when the stored bytes of a hosted Maven artifact no longer matched their recorded digest, the read was treated as a cache miss: with a proxy configured, the same coordinates were fetched from the upstream, served, and written over the operator's artifact and its digest. Such a read is now answered `500`; the upstream is not asked and the stored artifact and its pin are kept.
- **A ranged download of a raw file skipped the integrity check (GHSA-x5jx-6r5j-hjj9)** — a request with `Range` for a raw file whose stored bytes no longer matched their recorded digest was answered `206` with those bytes, and a mismatch on the streaming path was not counted in the integrity-failure metric. A range of a pinned raw file is now cut from one read of the whole file that passed its pin, and a file that fails it sends no byte (`500`); a pinned file larger than `raw.max_file_size` ignores the range and is sent whole through the streaming check. A streamed mismatch counts in `nora_storage_operations_total{operation="get",status="integrity_fail"}`.
- **The OIDC namespace scope of a Docker push was checked on a name other than the one written (GHSA-x5jx-6r5j-hjj9)** — a push was judged on the repository name as written in the request, while it was stored under the repository's canonical local name, so a scope that admitted a spelling with a registry-host prefix admitted a push into a repository it refused under its plain name. A write is now allowed only when the scope admits both the name as written and the repository the write lands in, on every Docker write route.
- **Completing a Docker upload removed the session before checking its repository (GHSA-x5jx-6r5j-hjj9)** — the final `PUT` of a blob upload took the session out of its table, and on a repository mismatch deleted its temporary file, before comparing the session's repository with the request's, so a client with push rights anywhere that knew another client's upload ID could abort that upload. The session is now taken out only for its own repository, under the same lock, as a cancel already did; a completion under another repository answers `400` and leaves the session in place, and a digest the upload cannot verify is refused before the session is touched.
- **Web UI token routes answered 500 naming an internal type when authentication is off (GHSA-x5jx-6r5j-hjj9)** — with authentication disabled (the default) they now answer `404` ("authentication is disabled").
- **An uploaded PyPI project was merged with the upstream's files of the same name (GHSA-x5jx-6r5j-hjj9)** — a project uploaded with `twine upload` was stored file by file but not made NORA's own, so its simple index (HTML and JSON) listed the uploaded files together with whatever an upstream listed under the same name, and `pip install <name>` without a pin installed a higher upstream version. Anyone who could publish to the upstream (for pypi.org, anyone) could have their package installed under an operator's internal name. An upload now makes the project NORA's own before its first file is stored, as `nora import` does: its index lists only its own files, no upstream is asked for it, and a proxy-cache write already in flight writes nothing into it. Projects uploaded before the upgrade become NORA's own at their next upload; until then list them in `curation.internal_namespaces`. See Changed.
- **Artifacts of an authenticated feed were marked cacheable by shared caches (GHSA-x5jx-6r5j-hjj9)** — immutable artifacts of every format were answered `Cache-Control: public, max-age=31536000, immutable` also when reading requires authentication; under RFC 9111 `public` lets a shared cache (reverse proxy, CDN) store a response to a request with `Authorization` and serve it to anyone. A response is now `private` (keeping `max-age`, `immutable` and the other directives a private cache uses, dropping `public` and `s-maxage`) when the request carried credentials or a curation bypass token, or when reading requires authentication and the request was not served as an anonymous read. Purge what a shared cache already stored: upgrading does not withdraw copies it kept.

## [1.4.10] - 2026-11-29

### Added
- `nuget.hosted_ids` (`NORA_NUGET_HOSTED_IDS`, patterns like `curation.internal_namespaces`) reserves NuGet package ids as NORA's own before anything of them is stored: no upstream is asked for such an id, by downloads, metadata, search or autocomplete, and a search host's package under it is not shown. Read at startup only. (#1210)
- **Docker: `GET` on an upload session answers how far it got (#1347)** — the OCI Distribution endpoint for the status of a chunked upload answered `405`. An active session now answers `204` with its `Location`, the `Range` received so far and `Docker-Upload-UUID`; an unknown, expired or finished session, one asked for under another repository, or one whose temporary file is gone answers `404 BLOB_UPLOAD_UNKNOWN`. Neither answer may be cached.
- A package `nora import` brings in is now stored under its own keys, `nuget/hosted/<id>/<version>/`, with its record beside its files, where the proxy never writes: a copy an upstream served under the same id and version before the import is never served in its place, and no file but the version's `.nupkg` and `.nuspec` is. Packages imported by an earlier NORA stay where they are and are served as before. After a rollback to an earlier NORA, a version imported with this one is not served (it is not served from the proxy's keys either). The exact id of a package NORA hosts is no longer sent to a search or autocomplete host, and a hosted download writes nothing under the proxy flat-container keys. (#1210)

### Fixed
- **`Retry-After` is what is left of the rate-limit window (#1339)** — when NORA answered `429` because an upstream rate-limited it, `Retry-After` was what the upstream said when it was asked: a later, shorter `429` shortened it while the upstream stayed closed longer, and with several upstreams the time spent asking the others was added to it. It is now what is left of the window when NORA answers, rounded up and at least 1 second, of the upstream whose window ends first; a Docker error body says what its header says.
- The OpenAPI document lists the `422` that `POST /api/tokens/revoke` answers to a body it cannot read, and documents `POST /api/v1/admin/tokens`, the admin route that mints a token of any role, which was missing from it (#1348).

### Security
- **The release SBOM files are signed (#1344)** — the four SBOMs a release carries (`nora-<tag>.sbom.{amd64,arm64}.{spdx,cdx}.json`) were attached unsigned: `cosign sign-blob` covered the binaries only, so an SBOM replaced next to an authentic binary could not be told from the release's own. Each SBOM is now signed by the release workflow (keyless Sigstore) and its `.bundle` attached beside it; every signature, binaries' included, is verified against the release workflow's identity before the release is published, and the post-release gate verifies the SBOM signatures. Verify one with `cosign verify-blob --bundle nora-<tag>.sbom.amd64.cdx.json.bundle --certificate-identity https://github.com/getnora-io/nora/.github/workflows/release.yml@refs/tags/<tag> --certificate-oidc-issuer https://token.actions.githubusercontent.com nora-<tag>.sbom.amd64.cdx.json`.

## [1.4.9] - 2026-11-28

### Fixed
- A Maven request NORA holds no copy for, when the upstream answers `429 Too Many Requests`, is now answered `429` with `Retry-After` instead of `404`. Maven does not retry a `404` and records it in `*.lastUpdated`, so a build failed with `Could not find artifact` until the update interval passed, although the artifact existed. The upstream is not asked again until its `Retry-After`, including the second attempt of a request already waiting on a `5xx`. Another upstream's `404` does not hide the limit, and a held copy is still served. `maven.upstream_429_retryable = false` (`NORA_MAVEN_UPSTREAM_429_RETRYABLE`) restores the `404`. Measured with Maven 3.9.9, which retries the `429` within the same build. Other formats follow. (#1325)
- A BuildKit or kaniko push of a new tag no longer fails while a Docker upstream is rate-limiting NORA. Both check a tag with a manifest `HEAD` before they write it, and NORA answered that check with the upstream's `429` — and, for the whole `Retry-After` window, with `429` for every new tag in every repository. A manifest `HEAD` by tag that NORA holds no copy of, while every upstream asked only rate-limits NORA, now answers `404 MANIFEST_UNKNOWN` (`Cache-Control: no-store`, `X-Nora-Rate-Limited: true`). A `GET`, a `HEAD` by digest and a tag NORA holds keep their answers. `docker.head_tag_rate_limited_as_404 = false` (`NORA_DOCKER_HEAD_TAG_RATE_LIMITED_AS_404`) restores the `429`. (#1332)
- **A 429 or 503 a client gets no longer names the upstream (#1335)** — when an upstream rate-limited NORA or its circuit breaker was open, the response body said `upstream maven:https://mirror.internal.example/maven2 is rate-limiting NORA, retry after 7 seconds` (Docker: the same in the OCI error message). Credentials were masked, the host was not, so any client, anonymous ones included, learned the address of a private mirror. The bodies now say what happened and when to retry (`upstream is rate-limiting NORA, retry after 7 seconds`, `upstream temporarily unavailable`); the upstream stays in the log. Status codes and `Retry-After` are unchanged; metric labels keep the upstream for now so dashboards keep working.

## [1.4.8] - 2026-11-28

### Changed
- **The release SBOM describes the binary, one file per platform (#1313)** — the SPDX and CycloneDX files attached to a release came from syft scanning the checkout: the v1.4.7 CycloneDX file listed 574 components, among them dev, test and Windows-only crates (`criterion`, `proptest`, `libfuzzer-sys`, `windows-sys`) and 17 repository files, and 557 of them had no checksum and 572 no license. Trivy refused to read it. `scripts/sbom.py` now builds the files from cargo's resolver for each release target — runtime crates as `required`, proc macros and build scripts as `excluded` — with the SHA-256 of every crate from `Cargo.lock` and its license, and the release fails before any image tag moves if a file is missing a crate, lists one that is not compiled for the target, carries a checksum that differs from `Cargo.lock`, or contains anything else the generator does not write. The assets are now `nora-<tag>.sbom.amd64.{spdx,cdx}.json` and `nora-<tag>.sbom.arm64.{spdx,cdx}.json` (332 and 331 runtime crates for 1.4.7). The problem and the approach — the SBOM from the crate graph, checked against `Cargo.lock` — were proposed by @Mattbusel in #1312.
- **The default read rate limit fits a build host: 5000 requests a second, burst 50 000, per client (#1326)** — the read bucket introduced in #1220 (1000 a second, burst 2000) was sized for one interactive client. A Spring Boot build resolves about 1200 files at once, so a CI runner with several jobs, or builds behind one NAT address, got `429`: measured on 1.4.7, 10 and 30 concurrent `mvn package` from one address failed every time, with Maven's own retries, while with the limiter off all of them passed and NORA used under one core. The read defaults are now 5000 a second with a burst of 50 000, so tens of concurrent builds from one address pass while the limit still bounds how fast one address can send requests (it is a request rate, not a guard against every way one client can load the server). Writes (`upload_*`) and authentication (`auth_*`) are unchanged. A configured `general_rps` / `general_burst` (or `NORA_RATE_LIMIT_GENERAL_RPS` / `_BURST`) replaces the new defaults; until 1.5 a read still gets the larger of `general_*` and `upload_*`, setting by setting, as since #1205.

### Fixed
- **A cached npm packument keeps the validators of its own body when two requests revalidate it at once (#1295)** — NORA stores a cached packument, the record of where it came from and its upstream validators (`ETag`, `Last-Modified`) as separate writes, in the background after the response. When two requests for one package revalidated it at the same time, a request whose answer was `304 Not Modified` could write the validators of the copy it held after a parallel `200` had stored a newer document, leaving the older document's validators next to the newer body; later revalidations then asked the upstream about a document other than the one stored. The writes of a package's cached documents now take the lock its publish and retention take, so they wait for each other; a body stored without validators drops those another body left; a `304` writes nothing when the stored body or its record is no longer the copy it confirmed, and clears the validators of a missing body only while it is still missing; and the cache write of a tarball request's metadata finishes even when the request is dropped. The writes of different packages do not wait for each other, and a `304` still reads the body once and uploads nothing.
- **Retention no longer deletes a package that an upload of the same path is writing (#1298)** — an RPM upload stores the package and then its metadata under the repository's lock, while retention deleted each file of a version under that file's own lock, from a plan made earlier. A package uploaded again at a path retention was deleting could be stored, deleted, and the upload still answered `201`: the package was gone and the repodata rebuilt afterwards did not list it. Debian uploads, Maven deploys and PyPI uploads had the same gap (a redeployed file left without its checksums, an uploaded file left unrecorded and unlisted). Retention now deletes a version of these formats under the lock its uploads hold, and only if the version is still the one it planned from: the same files, as old as they were. A version that changed in between, or was still being uploaded when the plan was made, is kept, is not counted as deleted, and is judged again on the next pass. A Maven checksum a client uploads is stored under the same lock as the file it belongs to.
- **Composer answers If-Modified-Since by date (#1315)** — the metadata endpoints compared `If-Modified-Since` with the `Last-Modified` they would send as a string, so only a client that returned the exact bytes got a `304`: the same date in RFC 850 or asctime form, or a later date (a cache that stores when it fetched), got the full document. The value is now parsed as an HTTP-date in all three forms (RFC 9110) and compared as a date; a value that is not one valid date, or is later than the server's clock, is ignored, and `If-None-Match` still decides alone. Composer itself sends back the value it was given and is not affected.
- **NORA raises its open-file limit at startup, so a container no longer stops accepting connections at about a thousand requests in flight (#1321)** — a container inherits the soft `RLIMIT_NOFILE` of its runtime, 1024 on a default Docker or Kubernetes node, while the hard limit there is usually 524288 or more. Every client connection and every open file takes a descriptor, so under load NORA logged `accepting a connection failed … (os error 24)` and stopped accepting: measured on 1.4.7 with 8 cores, 16 000 requests a second were served with p99 5.8 ms, and at 32 000 throughput fell to about 2 500 with 30-second timeouts. Go and the JVM raise the soft limit to the hard one when a program starts, so other registries in the same container ran with 524288; NORA now does the same on Linux, before its runtime opens anything, reads the limits from `/proc/self/limits` and logs them next to the connection limits, with a warning when the limit is below `max_connections` plus a reserve for files. The soft limit only ever moves up to the hard limit the process already has: to keep a lower ceiling, set the hard limit (`docker run --ulimit nofile=N:N`, `LimitNOFILE=N`). The systemd units, which set `LimitNOFILE=65535`, are unchanged.
- **NuGet search and autocomplete send a host only the protocol's own parameters, each internal-namespace term checked (#1329)** — `autocomplete` checked `id` against `curation.internal_namespaces` when the request had one and `q` otherwise, and both endpoints forwarded the client's whole query string, so `/nuget/v3/autocomplete?id=public.pkg&q=corp.lib` with `internal_namespaces = ["corp*"]` sent `corp.lib` to the public autocomplete service, and so did any parameter a client added (`?q=public&extra=corp.lib`). The query a host gets is now rebuilt from the parameters the NuGet search and autocomplete protocols define — `q`, `id` (autocomplete), `skip`, `take`, `prerelease`, `semVerLevel`, `packageType` — plus the `framework` filter some hosts take; anything else stays in NORA. When `q`, `id`, `packageType` or `framework` names an internal namespace the answer is built locally with no upstream request, and an empty term matches no pattern. The dotnet client sends only these parameters, so restore and search behave as before. An internal name written inside `q` with NuGet's field syntax (`PackageId:corp.lib`) is tracked in #1330.

### Security
- **`url` updated to 2.5.9 (RUSTSEC-2026-0592)** — `url` 2.5.8 overflows the stack in `Url::origin()` on nested `blob:` URLs, and NORA calls it in the Composer proxy when it decides whether an upstream's credentials go to a URL.

## [1.4.7] - 2026-11-18

### Changed
- **`nora gc --apply` and `nora retention-apply --yes` warn when a server runs on the same storage (#988)** — the commands take their own publish locks, not the server's, so their deletions are not serialized with the server's publishes, and the admin guide did not say whether the server should be stopped first. Before deleting, they now print one line on stderr when a server is running on the storage, and say how to run them safely: with the server stopped, or through the server's own `[gc]` / `[retention]` schedule. On local storage the check tests the lock each server holds on its `.nora-staging/` directory from start to exit, so the staging a crashed server left behind does not warn; an object store keeps no such lock, so on S3 and GCS the commands always say they cannot tell. The commands still run: this is a warning, not a refusal. Dry runs print nothing new. The admin guide (section 5.3) now says when to use the commands and when to rely on the server's schedule, and drops the `nora gc --dry-run` flag that never existed.
- **NORA's own date code moves off `chrono` (#1282)** — `chrono` is marked unmaintained (RUSTSEC-2026-0543). Every date NORA writes or reads now goes through one module on the `time` crate, which was already in the dependency tree, so the build pulls in no new crate. Nothing changes on the wire or in storage: the audit log, activity feed, backup metadata, Docker token `issued_at`, `Last-Modified` of raw files and Composer documents, apt `Release` dates, Maven `lastUpdated` and Composer upload times are written byte for byte as before, and upstream dates (npm `time`, PyPI, NuGet `published`, Go, Cargo, Conan, Pub, Ansible, Terraform, RubyGems, Composer) and stored backup metadata are read with the same leniency, including RFC 3339 with a space or lower-case `t`, offsets without a colon, leap seconds and fractions longer than nine digits. Golden tests pin each spelling, and a corpus of 5273 date strings pins what the parsers made of them before the change. `nora-registry` no longer depends on `chrono` itself; it stays in the tree only through `object_store`, and `deny.toml` keeps the advisory accepted for that reason.
- **Two builds of one commit give the same binary (#1301)** — the allocator's C code embedded the build's date and time, so two builds of the same source differed in a few bytes and a release asset could not be checked by building it again. The Dockerfile now fixes that clock (`SOURCE_DATE_EPOCH`), and building the `binary` target from a release tag gives the same bytes on every run.

### Fixed
- **An npm packument the upstream confirms is no longer written again on object storage (#1064)** — when a cached packument's TTL had expired and the upstream answered `304 Not Modified`, NORA read the whole packument from storage twice and wrote it back, only to move the body's modification time, which the freshness check read. On object storage every such revalidation downloaded and re-uploaded the body. A 304 now reads the body once and writes only the small validator sidecar, which records when the upstream last confirmed the copy, and freshness is read from there. A copy without such a record keeps the body's write time as before, and an upstream that stops sending validators leaves no stale record behind. The release age that curation falls back to for a version the first-seen ledger does not list is read as before. The responses are byte-for-byte the same.
- **Maven retention no longer leaves a retired SNAPSHOT listed in two corner cases (#1291)** — the fix for #1281 left two cases as they were in 1.4.5. A proxy fetch of a SNAPSHOT's version-level `maven-metadata.xml` that ran while retention removed that document could leave the document's checksums behind without the document. And an artifact whose id looks like a version of another artifact, such as `com.example.lib:1.0-SNAPSHOT` next to `com.example:lib`, kept the other artifact's version listed: after retention removed `com.example:lib:1.0-SNAPSHOT`, its `maven-metadata.xml` still listed the SNAPSHOT, and `<latest>` could name it, because the files under `com/example/lib/1.0-SNAPSHOT/2.0/` were counted as files of that version. The proxy fetch now writes a version-level document and its checksums under the artifact's lock, the lock retention takes to remove it. Whether a version is stored is now decided by that version's own files: each Maven key is read once into group, artifact, version and file name, and a key of another artifact or a `maven-metadata.xml` in the version directory no longer counts.
- **A request for a cached npm packument holds far less memory (#1305)** — one request for a cached packument held about ten times the document when the client asked for the abbreviated form (`Accept: application/vnd.npm.install-v1+json`, what pnpm sends), because the whole document was built as a tree in memory and the kept fields were copied out of it: ten parallel `pnpm install` runs of a package with a 16 MB packument, such as typescript, took NORA past 1.8 GiB. The abbreviated form is now read from the document in one pass, one version at a time, and the request holds at most about two and a half times the document. A request for the full document now holds it once: the local store reads a file into a buffer of its size rather than one grown by doubling, the record NORA keeps at the head of a cached copy is cut off without copying the document, and the tarball links of a copy are checked once per request rather than twice. The bytes a client gets are unchanged, and so are the storage round-trips of a request. The number of requests in flight is still not limited, so the memory still grows with them.

## [1.4.6] - 2026-11-17

### Added
- **The Docker repository page filters its tags (#855)** — the page of a repository lists its tags under a filter box: type part of a tag name, and the list keeps the tags that contain it, whatever the case. The heading says how many match, and a filter nothing matches says so. The filter is a plain form, applied when Enter is pressed, so the page needs no script for it. Without a filter the list of tags is as before.
- **`nora mirror go` fills the Go module proxy for an offline `go mod download` (#1185)** — `nora mirror` had no Go subcommand: `nora mirror go` exited with `unrecognized subcommand 'go'`, and Go modules could only be seeded by running the go command through NORA once. `nora mirror go --modfile go.mod` now reads the requirements of go.mod and the go.sum beside it (or the one given with `--sumfile`) and fetches each module version through NORA's `/go/` proxy, so NORA stores it under the key it serves and curation judges it as it judges a go client. A required module gets its `.info`, `.mod` and `.zip`, after the `replace` directives: a module replaced by another is fetched as the replacement, and a module replaced by a directory is skipped. A version that go.sum lists with a module hash gets the same three files, and a version listed only with a `/go.mod` hash gets its `.mod`, which the go command reads to build the module graph — unless go.mod's `go` line is older than 1.17 or missing: then `go mod download` downloads every module of the graph, and every go.sum version gets all three files. A directory replacement may be quoted, a space included (`=> "../local module"`). A requirement on a branch, tag or commit (`vnext`, `master`) is resolved through its `.info`, and the files of the version it names are fetched, as the go command fetches them; a query the go command resolves from the version list (`latest`, `v1`, `v1.2`) stops the command with its line and a hint to run `go mod tidy`. Paths and versions are escaped as the go command escapes them (`github.com/BurntSushi` is asked as `github.com/!burnt!sushi`). A file NORA cannot serve fails its module version, and the command exits non-zero. A go.mod or go.sum line that cannot be read stops the command with its file and line number, before anything is fetched. Measured with go 1.22.5 against a store filled only by `nora mirror go`, with the upstream and every other host unreachable: `go mod download`, `go build`, `go mod verify` and `go list -deps -test all` of a project with 10 requirements and 26 go.sum lines succeed; with go 1.22.5 and 1.26.3, `go mod download`, `go build` and `go mod verify` succeed for a `go 1.16` project whose go.sum lists a dependency only with its `/go.mod` hash, for a go.mod without a `go` line, for a quoted directory replacement with a space, and for requirements on `vnext` and `master`. On 1.4.5 the command does not exist.
- **Docker `metadata_ttl` can be set per upstream (#1222)** — one `[docker] metadata_ttl` window applied to every proxied tag, so an operator either revalidated every tag of every upstream, with the extra round trips and rate-limit pressure that brings, or served a re-pushed upstream tag stale. A `[[docker.upstreams]]` entry can now set its own `metadata_ttl`, in the same values: a positive number of seconds serves a tag copy from cache for that long, and a value that is not positive revalidates every pull. A copy takes the window of the upstream whose storage namespace it is stored under. An upstream without the key follows the global value, so a config without it behaves as before. A copy from the fallback chain (an upstream without `prefix` or `namespaces`) is stored under the first upstream's namespace, and takes that upstream's window.

### Fixed
- **A NuGet release keeps its age when the registration is refetched (#1146)** — with `min_release_age` set and upstream dates not trusted (`NORA_TRUST_UPSTREAM_DATES=false`, the default), a NuGet version's age was the modification time of the cached registration document, and every refetch after `NORA_NUGET_METADATA_TTL` rewrote that file, on a 304 too. A release that clients asked for more often than the minimum age never matured: the download was refused with "package is 0h old". NORA now records, per package, when it first saw each version listed in a registration index or page, and the age of a version counts from that moment: a refetch, 200 or 304, keeps it, and a version a later registration lists starts at zero. The record sits in storage next to the cache, survives restarts, and is carried by `nora backup` and `nora migrate`; a registration cached before the upgrade starts the versions it lists at its last write time. Other formats that date a release by a rewritten metadata file (pub, Conan, Cargo, Terraform, PyPI) are not changed by this entry.
- **A store-side copy on Google Cloud Storage overwrites an existing object again (#1162)** — `object_store` 0.13 had the GCS copy modes swapped (apache/arrow-rs-object-store#712): an overwrite sent `x-goog-if-generation-match: 0`, so a copy onto an existing object failed with 412 Precondition Failed, and a create-only copy never refused. NORA now uses `object_store` 0.14, which sends the precondition only for a create-only copy. S3, local and in-memory storage were not affected. Fixed by @jgrund.
- **UI pages no longer stat each stored file (#1172)** — the Go namespace pages and a Go module's versions page, and the npm, Cargo, PyPI, Conan, Pub, Ansible, Terraform and Raw package pages, listed storage and then read each listed file's size and time with a separate `stat()`, one after another. On S3 that is a HEAD request per stored version on every visit, so the pages slowed down as the cache grew. They now take size and time from the listing itself, which already carries them: a page costs the same number of storage requests whether a package has 3 versions or 40, and shows the same sizes and times as before. Measured on an S3 test server with one Go module of 200 cached versions: `/ui/go` went from 602 HEAD requests and about 3.3 s a visit to none and 0.3 s, the module page from 201 and 1.5 s to none and 0.5 s. On S3, a Go module version or a scoped npm tarball written by NORA 0.9.2 or earlier (before #534 changed how `@` is written in object keys) still shows as cached with its own size and time: where the prefix holds an `@`, these two pages also list its old form on S3, one more request a visit (GCS never wrote that form and is not asked). If a listing fails, they read each version's metadata as before instead of showing stored versions as not cached, and log a warning.
- **npm: tarball links follow the instance that serves them (#1180)** — a packument NORA keeps names each tarball at the `public_url` of the instance that wrote it. A store moved to another address sent `npm install` without a lockfile to the old one: `ECONNREFUSED` on 1.4.2, and `ETARGET` from 1.4.3, where the versions with links outside NORA and the upstream are left out. Now a link of NORA's own form to a tarball NORA holds moves to the serving instance's address, in the cached packument and in published ones, when the link names this instance's current address or the address NORA wrote into the copy when it stored it. A copy stored by an earlier release has no such record: its links to another address are external, and the packument is fetched again while the upstream answers, which writes the record. A version whose tarball NORA does not hold stays out of the packument while the upstream is down, as before.
- **A proxied artifact served right before a stop is kept (#1181)** — A graceful stop now waits for the proxy cache writes that run after their response, within the same 10 seconds it already gave the background schedulers, so an artifact served right before the stop is kept and is served after a restart even without the upstream. The total stop time does not grow. A write still running at the end of those 10 seconds is named in a warning and fetched from the upstream again later.
- **Downloads no longer wait out the object store's retries while the store is down (#1182)** — with S3 or GCS storage stopped or not answering, a download waited for the store client's retries before NORA answered: about 70 seconds to a minute or more, or until the client gave up when the store took connections but never answered, and then often with a 404 or 500 that clients take as final. A read now waits at most `[storage] answer_timeout_secs` (default 10, env `NORA_STORAGE_ANSWER_TIMEOUT_SECS`) for the store to answer; a body that has started streams at its own pace as before. A request the store left unanswered is answered `503 Service Unavailable` with `Retry-After: 30` instead of the 404, 500 or 502 it would have had; any other answer, including what a proxy served from its upstream, is unchanged. While the store has not answered, proxied artifacts are served without being cached and writes are refused at once with 503, until the store answers again. `/ready` is unchanged. Set `answer_timeout_secs = 0` to wait as long as the store client retries, as 1.4.5 did, for example for a slow store that is recovering.
- **`nora mirror pip` and `nora mirror cargo` fill a store that an offline client installs from (#1183)** — `nora mirror pip` fetched only the project page `/simple/<name>/` of each requirement, and `nora mirror cargo` only the `.crate` files. Both still reported every package as mirrored. In an isolated network, `pip install` against the store found no version (`from versions: none`) and `cargo fetch` got `502` for every sparse index entry. Now `nora mirror pip` fetches every file of the pinned version of each requirement: each wheel and the sdist, because the platform and Python version of the client that installs later are not known. `nora mirror cargo` fetches the sparse index entry of every locked crate as well as its `.crate`. A requirement that is not pinned to one version (`>=`, `~=`, a wildcard or no version) names no files, so it is reported as failed and the command exits non-zero. A requirement whose files NORA cannot serve, or a crate whose index entry is missing or does not list the locked version, is reported the same way. Requirements files written by `pip-compile --generate-hashes` are now read correctly: before, continuation lines, `--hash` options, extras and environment markers were read as package names and versions. Measured with pip 22.0.2 and cargo 1.96.0 against a store filled only by `nora mirror`, with every upstream unreachable: `pip install` of `requests` 2.32.3 and its four dependencies, and `cargo fetch --locked` of five crates, now succeed. On 1.4.5 both fail.
- **`nora mirror docker` mirrors multi-platform images (#1184)** — for an image published as an index (`alpine:3.20`, and most official images), the mirror stored only the linux/amd64 manifest and then pushed an index that lists every platform and attestation, so NORA refused it: `rejecting manifest push: references an absent blob/sub-manifest (sha256:6243dec9…)` (the amd64 attestation, the second entry of the alpine:3.20 index) and `Mirror failed: 1 packages failed`. An image pinned by its index digest (`alpine@sha256:…`) failed as well, because the platform manifest was pushed under the index digest. Now every manifest an index lists, and every blob those manifests reference, is stored before the index, platform manifests under their own digests, so the tag or the pinned digest is the upstream index byte for byte and pulls on any of its platforms. An index that lists another index is followed down (at most 4 levels). Mirroring a multi-platform image therefore downloads and stores all its platforms, not one. Separately, after a `docker pull` of the image through NORA, NORA reported the cached blobs present, the mirror skipped them, and the manifest push was refused because the repository itself did not hold them; the mirror now asks NORA to mount such a blob into the repository (`POST /v2/<name>/blobs/uploads/?mount=<digest>&from=<name>`) and uploads it when the mount is not possible.
- **`[tls] ca_cert` now covers the S3 and GCS storage client (#1186)** — the CA bundle named by `[tls] ca_cert` (`NORA_TLS_CA_CERT`) was trusted only by the clients for upstream registries and import. An S3-compatible store with a certificate from a private CA (MinIO, Ceph RGW, an on-prem gateway) was refused at the handshake, so `/ready` stayed 503 and every write failed with a log that said nothing about the certificate. The object store client now trusts every certificate in the bundle as well, on top of the system trust store, which stays in use; `nora migrate` builds both ends the same way. A bundle that cannot be read or holds no usable certificate stops a start on S3 or GCS with exit code 78 and the bundle's path. Deployments on local storage do not read the bundle for storage.
- **Docker: a tag that no upstream has is remembered for a short time, and concurrent requests for it share one round of upstream requests (#1192)** — a manifest that exists nowhere reached every upstream on every request: a CI loop over a missing image multiplied the load on the upstreams until they rate-limited NORA, and then public pulls failed as missing too. Now the first request asks the upstreams, concurrent requests for the same tag wait for that answer, and a tag that every upstream answered `not found` for is answered `404` without asking again for `[docker] miss_ttl` seconds (`NORA_DOCKER_MISS_TTL`, default `30`; `0` turns the remembering off). A miss is remembered only when every upstream asked said `not found`: an upstream that failed, refused NORA's credentials, or rate-limited it leaves the miss unremembered. A tag pushed to NORA is served at once. Referrers tags (`sha256-…`) are never remembered, so their answers during an outage are unchanged.
- **Docker `tags/list` lists the tags of the upstream a name routes to (#1218)** — `GET /v2/<name>/tags/list` read only NORA's own storage, so for a name that is proxied (Docker Hub, or a `[[docker.upstreams]]` entry) it listed only the tags already copied, and a client that resolves versions through this endpoint, such as Renovate's Docker datasource, saw only those. The listing now merges the upstream's tags with the local ones, in ASCIIbetical order, the way `manifests/<tag>` resolves them, and reads every page the upstream sends, whether its `Link` header comes in one field or several. It honours `n` and `last`, and sends a `Link` header with `rel="next"` when more tags follow. A short name also lists the tags of its `library/` official image. A name with a push of its own is hosted: its listing is answered from local storage, without asking the upstream. Curation refuses a name it blocks before any upstream is asked, an internal namespace is never sent upstream, and a name no upstream serves is answered from local storage only. An upstream that refuses NORA the listing with a `403` makes the answer `502` with a `DENIED` body, never an empty list. When an upstream fails, a listing with local tags is served as stale (`X-Nora-Stale: true`) if `serve_stale` is on, as a stale manifest is; otherwise, and when there are no tags to serve, the answer is `502` with an `UNAVAILABLE` body. When the registry cannot read the keys of its own pushes, the listing answers `503` and asks no upstream, rather than listing the copies it could read.
- **`terraform init` works on a warm cache while the Terraform upstream does not answer (#1230)** — with an upstream that accepts the connection and never answers, every Terraform metadata request waited for `NORA_TF_PROXY_TIMEOUT` twice before the stored copy was served (the failed request was retried once first): about 61 s with the default 30 s, while Terraform gives up on a mirror request after 10 s and tries twice, so `terraform init` failed although every provider it needed was cached. The network mirror `index.json` and `{version}.json` also came back unmarked, with `Cache-Control: public, max-age=60`, nothing was logged, and with the circuit breaker on, an open breaker answered `503` instead of the stored copy. Now, when a stored copy is there to serve stale, the upstream is asked once, for at most the new `revalidate_timeout` (`NORA_TF_REVALIDATE_TIMEOUT`, default 5 s, never longer than `proxy_timeout`), and an open breaker serves the copy at once. With `trust_upstream_dates` on, the release-date query to registry.terraform.io shares that time with the revalidation, so download metadata and the mirror `{version}.json` also come within it. Every such answer, on the mirror paths and on the provider version list, download metadata and module version list alike, carries `X-Nora-Stale: true` and `Cache-Control: public, max-age=0, must-revalidate`, is logged as a warning and is counted in the new `nora_proxy_stale_served_total{registry}` metric; a request the stale version list answers with a `404` or `502` is neither logged nor counted. A stored copy that is not JSON is never served and does not cost the request its retry, and a version list the upstream answers with something that is not JSON is not stored: the stored copy is served stale instead. Measured with Terraform 1.9.8 against an upstream that never answers and default settings: `terraform init` now completes in about 11 s from the cache, where 1.4.5 fails after 21 s. With no stored copy nothing changes: the full `proxy_timeout`, one retry, then `502` (`503` with the breaker open). A copy within `metadata_ttl` and a stored provider archive are still served without asking the upstream, and an upstream that answers still refreshes the copy. `revalidate_timeout = 0` is refused at startup, since a stored copy would then never be refreshed.
- **A cached proxied image pulls while its Docker upstream is down (#1253)** — with the upstream unreachable, answering 5xx or skipped for its open circuit breaker, `docker pull` of an image NORA had cached failed with `every upstream registry failed to answer`. Docker 29 (containerd image store) pulls the attestation manifest that BuildKit and Docker Hub put in an image index, and looks up its signatures and attestations under the tag `sha256-<digest>` (the OCI referrers tag schema); the upstream had answered `404` for that tag, NORA kept no copy of a `404` and answered the lookup `502`, and docker ended the pull. With `serve_stale` on (the default), such a tag that NORA holds no copy of is now answered `404 MANIFEST_UNKNOWN` with `X-Nora-Stale: true` while no upstream answers, as a registry without referrers answers it, and the pull completes. That `404` carries `Cache-Control: no-store`, so an HTTP cache in front of NORA does not keep it and go on hiding the tag once the upstream is back. Only that exact form (`sha256-` and 64 lowercase hex digits) is answered so: any other tag NORA has not cached stays `502` while the upstream is down, so a client does not conclude the image does not exist; an upstream that rate-limits NORA or refuses its credentials keeps its `429` or `502 DENIED`; with `serve_stale = false` nothing changes. The lookup's `404` says only that NORA knows of no signatures or attestations at that moment; a verifier that requires a signature still fails.
- **The Hugging Face card on the dashboard opens a page, and Hugging Face is in the sidebar (#1257)** — with Hugging Face enabled, the dashboard showed its card, but the card linked to `/ui/hf`, which answered `404`, and the sidebar left Hugging Face out. `/ui/hf` now lists the repositories NORA has cached files for, each with its file count and size, and a repository's page lists its cached files by digest with the `HF_ENDPOINT` command to download through NORA; an id with no cached file has no page. The page answers to the repository id with its slash encoded or not, and in the Hub's own letter case. The sidebar lists Hugging Face when it is enabled, and every card on the dashboard now links to a page that answers.
- **The dashboard says when a registry's upstreams are hidden (#1258)** — the Mount Points table showed `-` in the upstream column for a caller who is not signed in, the same as for a registry with no upstream, so a proxy that was configured and working looked unconfigured. The addresses stay hidden from such callers, as since #934. The column now reads "Hidden — sign in to see" where signing in is possible, or "Hidden" on an instance without authentication. `/api/ui/dashboard` says the same in a new `proxy_hidden` field per mount point. RPM and Debian upstreams, configured per repository, are reported like the other formats.
- **A command that exits on an error still writes its last log line (#1264)** — `NORA_LOG_FILE` was written from a queue that `process::exit` did not drain, so the line logged just before an error exit, usually the error itself, could be missing from the file. NORA now writes the file from its own thread and gives the queue about a second to reach the file before any exit, a return from `main` or a panic. A log file that takes no writes holds up no request and no shutdown. `tracing-appender` is no longer a dependency.
- **A `docker push` to a proxied name succeeds after a pull of the same image through NORA (#1270)** — after `docker pull` of an image through a proxied name, `docker push` of that image back to the same name failed: the client was told `Layer already exists` and then `manifest references an unknown blob` (`400 MANIFEST_BLOB_UNKNOWN`), although NORA held every layer. The layer probe found the copy the pull had cached under the upstream namespace, while the manifest check looked only under the bare name. The manifest check now looks up each layer and each sub-manifest of an index the same way the probe does, the namespaced copy and then the bare name, so the push is accepted.
- **`migrate-docker-keys` no longer writes a proxied copy under its namespace a second time (#1271)** — the migration treated a key as already namespaced only when its first segment had a dot. A copy pulled through an upstream whose namespace has none, such as `http://harbor:5000` (namespace `harbor`) or `http://localhost:5000` (`localhost`), was taken for a bare image name and copied to `docker/<namespace>/<namespace>/…`. The namespace of each Docker upstream is now read from the configuration, explicit or derived from its URL, with the same rule the proxy uses, and such copies stay where they are. Legacy keys still move under the first upstream's namespace, and a name whose first segment holds a dot is classified as before. A bare key under an upstream's namespace is kept when it has no push record, because it cannot be told apart from a copy; a repository with a push record keeps its keys. `--dry-run` reports the same decisions as the real run.
- **Maven retention stops advertising the versions it deletes (#1281)** — a retention rule deleted a Maven version's files but left the artifact's `maven-metadata.xml` as it was, so the document went on listing the deleted version, and `<latest>` or `<release>` could still name it. A client resolving `RELEASE`, `LATEST` or a version range picked that version and got a 404. Retention now removes the versions it deleted from the stored document, points `<latest>` and `<release>` at the highest version left, rewrites the document's checksums, and deletes the document when no version is left. Versions a hosted+proxy read merged in from an upstream (#885) stay listed. A retired SNAPSHOT's own `maven-metadata.xml` and checksums are deleted with it: left behind, they kept the version directory alive and the next deploy listed the version again. A dry run changes nothing.

### Security
- **quick-xml 0.41 (RUSTSEC-2026-0194, RUSTSEC-2026-0195, #799)** — with `object_store` 0.14 the lock no longer carries quick-xml 0.39, whose attribute and namespace parsing could exhaust memory on a crafted S3 response. The two advisories were accepted until now; `cargo audit` and `cargo deny` pass without them. Fixed by @jgrund.
- **Upstream addresses on the dashboard no longer show the credentials written into them (#1258)** — for a signed-in caller, a read-only token included, the Mount Points table and `/api/ui/dashboard` listed each upstream address as configured. An address written with credentials in it, such as `https://user:token@mirror.example/simple`, showed them in full. The addresses are now read by the URL parser the proxy client uses and shown without their `user:password@` part, in every spelling the client accepts. An address that parser cannot read is not shown. Credentials kept in the separate `auth` settings were never shown. If you wrote credentials into an upstream address, consider rotating them and moving them to the `auth` setting for that registry.
- **Upstream credentials written in an address stay out of every output (#1262)** — Upstream credentials written in the address (`https://user:secret@host`) no longer reach `/metrics`, a 503 or 429 body, the log or the quarantine journal when the address is spelled `https:///user:secret@host`, `https:/user:secret@host`, `https:user:secret@host` or with backslashes. The proxy client accepts these spellings and sends the credentials, but the circuit breaker key and the log filter missed them, and the breaker key is a `/metrics` label that is readable without signing in by default. Every output now reads the address with the proxy client's parser. A password with a space, a quote or angle brackets, and an address written without a scheme, are masked too, and an upstream address refused at startup is no longer printed with its credentials.  Docker: an upstream configured with credentials in its address and no `namespace` stored its proxy cache under the user name (`docker/<user>/…`), which the Docker list shows. The namespace is now the host. After the upgrade, images cached before are fetched from the upstream again into `docker/<host>/…`; offline, they are not served from the old place. The old directory stays in storage, and the Docker list keeps showing its name, the user, until it is removed: after upgrading, delete `docker/<user>/` from storage. It holds that upstream's proxy cache, which is fetched again on the next pull; before deleting it, check that no image was pushed to NORA under a name starting with `<user>/`, since such an image is stored in the same directory. To keep that cache instead, either set `namespace = "<user>"` on that upstream before upgrading, which keeps the user in the storage keys and in the list, or move `docker/<user>/` to `docker/<host>/` in storage.  A configuration file that cannot be read is now reported by its path, line and column and the parser's message, without quoting the line, which could hold the password of an upstream address; a value the message quotes is masked. The same applies to a reload on SIGHUP and to a skipped `config.toml` in the working directory.

## [1.4.5] - 2026-11-15

### Added
- **Composer (PHP) registry (#1027)** — NORA hosts and proxies Composer 2 packages. It is off by default: enable it with `[composer] enabled = true` or `NORA_COMPOSER_ENABLED=true` (`NORA_REGISTRIES_ENABLE=all` includes it). With `repositories` pointing at `http://nora:4000/composer`, `composer require`, `install` and `update` fetch from Packagist, or from the upstreams in `[composer] proxies` tried in order, through NORA: package metadata is cached as the upstream sent it and served with every download URL rewritten to NORA, and an archive is fetched only from the URL the upstream's metadata lists for that version and reference, then cached with its checksum verified. Packages are published with `PUT /composer/packages/upload/{vendor}/{package}/{version}` (the zip as the body, versions immutable), and a package with any uploaded version is served only from its uploaded versions, never merged with an upstream's. `composer audit` is forwarded to the upstream's advisories API; a hosted or internal name is never sent, and an upstream that cannot be read, or offers advisories only inside its metadata, is a `502`, not a clean report. Curation names a package by `vendor/package`: blocklist, allowlist, minimum release age, digest quarantine and internal namespaces apply. `github_token` lifts the 60 requests an hour GitHub allows an anonymous client for Packagist's archives, and, with curation on, NORA lists only versions it serves an archive of and no VCS `source`, so Composer cannot clone a release curation refused; without curation, `keep_source = false` drops the sources. The web UI lists the packages and, per package, each version as hosted or cached. With several upstreams, a package belongs to the first upstream that has either of its two metadata documents, cached or answered, and both documents and the archives come from that upstream; an upstream that fails (unreachable, `5xx`, `401`, `403`, `429`, or an answer that is not Composer metadata) ends the search: its cached copy is served stale (`serve_stale`), otherwise the answer is `502` (`429` for a rate limit), and no later upstream's package of the same name is served. An archive a `composer.lock` names keeps installing from NORA's cache after the branch it came from moves on, under the same curation and release-age checks. Not in this release: Composer 1, search, `nora mirror` and `nora import`, retention, VCS sources, uploading branch versions and deleting a version. Contributed by @MohammadMD1383.

### Changed
- **Maven directory pages come from the repository index (#1216)** — `/ui/maven` and its directory pages listed storage and read every file's metadata on each visit (0.6 s a visit with about 4000 versions on local storage, 11–12 s on S3); they now read the in-memory repository index, and a version page lists its files in one listing. The count shown per directory is now the count of primary files, as the dashboard and `/api/ui/stats` count them: checksum files and `maven-metadata.xml` are no longer counted. An upload, an uploaded checksum or `maven-metadata.xml`, and metadata cached from an upstream show on the pages at once, including one that lands while the index is being rebuilt.

### Fixed
- **A Terraform provider or module asked for on a cold cache resolves from the upstream (#1150)** — a provider's download metadata and a module's source address were stored in the background after NORA answered, and Terraform asks for the archive about 80 ms later; when that write had not landed, another replica answered, or the entry was evicted, a provider file fell back to a constructed `releases.hashicorp.com` address (a `404` for every provider hosted elsewhere, and past a NORA-to-NORA chain) and a module source was `404`. On a miss NORA now asks the upstream for the file's download metadata, or the module's download endpoint again, and fetches only what it gives; nothing is guessed. A provider file whose URL carries a query (a signed link) or a fragment, or a percent-encoded file name, is matched by the file name of the URL's path and fetched with the URL whole. The file links NORA answers in the download metadata and the network mirror name each file by that path, without the upstream URL's query or fragment, which NORA keeps and sends when it fetches the file. A module source whose upstream answers without `X-Terraform-Get` is a `502`, as the module download already answered, not a `404` a client reads as a missing module.
- **A Docker upstream that rate-limits NORA is a `429` that says so, not a missing image (#1191)** — when an upstream answered `429 TOOMANYREQUESTS` (Docker Hub over its pull limit), a manifest or blob NORA did not have cached was answered `404 MANIFEST_UNKNOWN` / `BLOB_UNKNOWN`, so `docker pull` printed `manifest unknown` for an image that exists, no client retried, and the `Retry-After` was dropped. Such a miss is now `429` with `Retry-After` and an OCI `TOOMANYREQUESTS` body that names the upstream and the wait; `docker pull` prints `toomanyrequests: …`, and containerd, BuildKit, skopeo and podman retry it (skopeo and podman after the `Retry-After`). The wait is the upstream's `Retry-After` in seconds, at most 60 s (skopeo and podman wait no longer); without one in seconds it is 30 s. Until it has passed NORA does not ask that upstream again: containerd and BuildKit retry a `429` at once, five or six times, and each retry would have gone to the upstream that is already refusing. In the fallback chain the limited upstream is skipped, as one with an open circuit breaker is, and the next one can still serve the image; when none serves it, the `429` decides over another upstream's `404`, since the image may be on the limited one. A `429` does not count toward opening the circuit breaker. The wait is kept per NORA process, as the breaker is. A `429` from an upstream's token server is still answered `502`.
- **NuGet search and autocomplete work from `dotnet` and Visual Studio (#1215)** — the service index listed search and autocomplete under bare types, while NuGet clients look them up by a versioned type only, so `dotnet package search` and Visual Studio said "The source does not have a Search service!"; both are now also listed under `/3.0.0-beta` and `/3.0.0-rc`, as nuget.org lists them. `GET …/autocomplete?id=<package>` lists that package's versions instead of package IDs, and the `@id` a search result gives for a version (`registration/<id>/<version>.json`) answers. A hosted package's versions come from its own records and no upstream is asked (`503` when those records cannot be listed). A registration leaf takes its listing from the registration NORA stored, so an unlisted version stays unlisted, and its upstream request carries the configured proxy credential.
- **pnpm and yarn install through NORA via corepack (#1225)** — a version manifest (`<name>/latest`, `<name>/<version>`) asked for with `Accept: application/vnd.npm.install-v1+json` was answered as an abbreviated packument, `{"name":…,"versions":{}}`, and corepack failed with "Cannot destructure property 'tarball' of 'versionMetadata.dist'". As on registry.npmjs.org, only a packument is abbreviated now; manifests and dist-tags go out whole whatever the `Accept`.
- **With `docker_anon_pull` on, a push with credentials works (#1226)** — NORA answered the `/v2/` ping `200`, so docker never sent the credentials `docker login` stored: a login with any password succeeded and a push failed with `unauthorized`. With `docker_anon_pull` on, the ping now answers `401` with a Bearer challenge naming `/api/docker/token`, as Docker Hub does: a client without credentials gets a token that pulls, one with credentials (Basic from docker, skopeo and podman, the password form from containerd) a token carrying its user and role, and a wrong password is a `401` that counts toward the lockout. A token lives 300 s and is honoured on `/v2` paths only; its key is kept in `token_storage/docker-token.key`, so replicas sharing that directory share it. A token issued for an API token sent as the password ends when that API token is revoked or expires. `POST /api/docker/token` accepts a body of at most 64 KiB (`413` above), and containerd's retry of a refused password, from the same address within 30 s, is not counted a second time. Without `docker_anon_pull` nothing changes.
- **NuGet search no longer stops restore, says when it is unavailable, and finds imported packages (#1233)** — search and autocomplete are proxied to their own hosts (`nuget.search_service`, `nuget.autocomplete`), yet they reported to the one `nuget` circuit breaker, so a failing search host opened it and restore of a package not cached yet got `503` while the package source was healthy; each search host now has a breaker of its own, `nuget:<url>`, with its `nora_circuit_breaker_state` series exported from start, and the package source keeps `nuget`. With the search host unavailable, search answered `200` with whatever the local index held, an empty page included, which a client reads as "no such package"; the local index now answers, marked stale, only when the page asked for has entries, and otherwise search and autocomplete answer `503` (with `Retry-After` when the breaker is open). A package brought in by `nora import` was not found by search although restore installed it, and an id an upstream had served before showed the upstream's versions; search and autocomplete now list NORA's own packages with the versions NORA holds, ahead of the search host's results and in place of the host's entry for the same id, keeping to `skip` and `take`. When NORA's own packages cannot be listed, search answers `503` rather than the host's view of them. Pages merged from a live search host hold to `skip` and `take` without gaps where the host lists an id NORA does not show, `totalHits` is exact for results of up to 100 entries and never below what the pages hold above that, a page deeper than NORA reads the host for is a `503`, and `take` is held to 1000, as nuget.org holds it. Autocomplete through a live host lists NORA's own ids first and no id in an internal namespace. A registration leaf whose stored registration cannot be read is a `503`, not a `404`.

### Security
- **Curation and namespace isolation are checked under the names a proxied request is sent by (#1150)** — on a cache miss in proxy mode, a package name or version could hold a byte that curation saw but the upstream request did not carry (a control character, or `?` or `#`, which end a URL path), so the upstream could be asked for a different name than the one blocklist rules and `internal_namespaces` were checked against: a refused package could be fetched and cached, and an internal name could reach a public upstream together with the configured upstream credential. This applied to Terraform provider downloads and to the proxy paths of Go, Maven, npm, Cargo (the version), PyPI, NuGet, CPAN and Hugging Face; the Debian and RPM proxies, which no curation rule covers, could fetch another file and cache it under the name asked for. Each format now checks its names and versions against the characters the format allows before curation, storage or the upstream sees them, and answers `400` otherwise; a Terraform provider file is fetched only from the address, and under the file name, that the upstream's download metadata gives. The Debian and RPM proxies check their paths the same way. Storage keys refuse control characters, and a PyPI upload or Maven deploy under such a name is refused instead of stored where reads do not reach it; `?` and `#` stay plain bytes where no upstream URL is built from a key (raw files). Names legitimate in each format keep working, measured against each client's own rules (`@` in CPAN files, `~` in Maven and `^` in RPM versions, `=` in Go versions). Cached files that went through the checks before, and hosted repositories, were not affected. After upgrading, review proxied files in storage for names you do not expect.
- **rustix 1.1.6 (RUSTSEC-2026-0486, #1231)** — rustix 1.1.4's xattr functions marked unwritten bytes as initialized when given a zero-length buffer. NORA's own code uses rustix for file locks only; the update keeps the dependency audit clean, and no Linux build input changes.
- **quinn-udp 0.5.16 (RUSTSEC-2026-0538, #1236)** — quinn-udp 0.5.15's receive loop could spin after a truncated datagram. It is not built into NORA (an optional dependency of `reqwest` that NORA does not enable); the update keeps the dependency audit clean, and no Linux build input changes.

## [1.4.4] - 2026-11-07

### Added
- **Docker upstreams can own namespaces (#1188)** — `namespaces = ["team-*"]` on a `[[docker.upstreams]]` entry binds names by their first path segment (an exact segment, or a stem followed by `*`) to that upstream. A bound name is asked of that upstream only, with the whole path (no prefix stripping, no `library/` retry), its copy is stored under that upstream's namespace, and whatever the upstream answers is final: before, under `default_action = "allow"`, a 401 or a missing tag at the private registry let the next upstream serve a same-named public image. An upstream with `namespaces` is no longer asked for any other name, under either `default_action`. `NORA_DOCKER_PROXIES` takes them as a fourth field, `url|auth|prefix|team-*;ops`. Overlapping namespaces, a namespace that holds for a `prefix`, and an entry that is not a segment or a stem with `*` refuse to start. Downgrading to 1.4.3 or older ignores `namespaces` and puts the private registry back into the fallback chain; switch those names to an explicit host (`prefix` and `default_action = "deny"`) before downgrading.

### Changed
- **A `[[docker.upstreams]]` entry with an unknown key, or a `prefix` with `*` or `?`, refuses to start (#1188)** *(Action may be needed)* — an unknown key in an upstream entry used to be listed in the startup warning and ignored, so a misspelt `namespaces` would have left a private registry in the fallback chain. A `prefix` is matched literally, so `prefix = "*"` matched no name; under `default_action = "deny"` it refused every image that no other `prefix` routed. Both are now startup errors that name the entry. Copies of public names are stored under the first upstream without `namespaces`, which is the first upstream for every configuration that does not use them. The `403 DENIED` refusal under `default_action = "deny"` now says that no `prefix`, `namespaces` or registry host routes the name; it named only `prefix`.
- **A Docker image pushed under a registry host or an upstream prefix is kept under that name** *(Action may be needed)* — a push to `nora.example/quay.io/org/img` was stored as `org/img`, and one to `nora.example/hub/acme/tool` (`hub` an upstream `prefix`) as `acme/tool` (see Security). Such a push is now its own repository, kept apart from bare names and from the copies an upstream serves under its namespace; `docker.io`, `index.docker.io` and `registry-1.docker.io` still name the bare repository. The catalog, the repository list and the web UI show it under its full name. Images pushed this way by 1.4.3 or older stay where they were stored, under the shorter name, and are still served there; push them again to have them under the full name. A rollback to 1.4.3 does not see what 1.4.4 pushed under a host or prefix. An upstream `namespace` or `prefix` of `_` stops the start.

### Fixed
- **`npm search` works through NORA (#1148)** — NORA forwarded the path of an npm registry endpoint such as `/-/v1/search` but not its query string, so the upstream got a search with no `text` (registry.npmjs.org: `400 'text' query parameter is required`) and `npm search` failed with `E404 'search' is not in this registry`. The query now reaches the upstream as the client sent it. Under a namespace filter (`curation.internal_namespaces`) or with scopes owned by a private upstream (`npm.proxies` `scopes`), a search that names an internal package or such a scope — `@internal/x`, `scope:vendor`, `corp-billing` matching `corp-*` — is refused with `422` and the reason, and is not sent upstream, as an `npm audit` carrying such names already is; npm prints the reason.
- **A proxied Docker miss carries an OCI error the client prints (#1189)** — when no upstream had a manifest or blob, NORA answered a bare `404` (or `502`/`503`) with an empty body, and `docker pull` printed only `Error response from daemon: unknown:`, so a missing tag could not be told from a broken proxy. Every miss on the proxy path now answers `application/json` with an OCI error: `404 MANIFEST_UNKNOWN` (with the name and reference) or `404 BLOB_UNKNOWN` (with the digest), as a miss of a pushed image already did; `502 UNAVAILABLE` when every upstream failed; `503 UNAVAILABLE` with `Retry-After` when an upstream was skipped for its open circuit breaker; and, as before, `502 DENIED` when an upstream refused NORA's credentials. `docker pull` now prints `manifest unknown`; dockerd does not print the body of a 5xx.
- **`systemctl reload nora` works with the shipped units (#1190)** — the deployment guide says `systemctl reload nora` re-reads the configuration, but the unit in the `.deb`/`.rpm` packages, `deploy/nora.service` and the one `install.sh` writes had no `ExecReload`, so systemd refused the job (`Job type reload is not applicable for unit nora.service`) and the only way to apply a new curation policy without a restart was `kill -HUP` by hand. The three units now send the same SIGHUP (`ExecReload=/bin/kill -HUP $MAINPID`); the process keeps running and its PID is unchanged. After upgrading the package, `systemctl daemon-reload` picks up the new unit (the package scripts do it); a unit installed by `install.sh` is updated by running it again.
- **A Docker image name behind a registry host no upstream serves is no longer answered by another registry (#1195)** — `nora.example/quay.io/project1/service1` with only Docker Hub configured was stripped to `project1/service1` and asked of the fallback chain, so whoever registered that name on Docker Hub decided what a client asking for quay.io received, and a cached Docker Hub copy was served under the quay.io name. Such a name is now asked of no upstream: it is answered from NORA's storage only (an image pushed to NORA under that host is still served) and is otherwise `404`; under `default_action = "deny"` it is refused as before. A host names an upstream by its storage namespace or by the host of its `url`, so `registry.gitlab.com/…` reaches an upstream at `https://registry.gitlab.com`, whose namespace is `gitlab.com`. `docker.io`, `index.docker.io` and `registry-1.docker.io` all name Docker Hub; without a Docker Hub upstream they go to the fallback chain as before. To proxy another registry by its host, add it as an upstream.
- **A Docker upstream that refuses NORA's credentials is a `502` that says so (#1196)** — an upstream that answered `401` with a challenge NORA cannot answer with a token (Harbor's `Basic realm="harbor"` for a robot account without access to the project), or whose token server refused the credentials with `401` or `403` (Docker Hub's "incorrect username or password"), was logged as "every upstream failed" and answered with an empty `502`, as an outage would be. Both are now logged at `warn` with the upstream's URL, as "upstream refused NORA's credentials" or, with no credentials configured for it, "upstream requires credentials and none are configured for it", and answered with `502` and an OCI `DENIED` body that names the refused credentials. As before, such a refusal does not count toward opening the circuit breaker, and in the fallback chain another upstream's answer still decides. A `401` that persists after the token server issued a token stays a `404`: Docker Hub answers a repository that does not exist that way, so it cannot be told from a refusal.
- **The Traefik example in `deploy/traefik.yml` no longer cuts a docker push at 60 s (#1197)** — its `websecure` entry point kept Traefik v3's default `readTimeout`, so a layer whose upload took longer than a minute was ended with `499` and the push failed. The example now sets `transport.respondingTimeouts.readTimeout: 0`; a deployment copied from it should add the same, or a value longer than its slowest push.
- **An open circuit breaker on one Maven or Docker upstream no longer stops the request (#1198)** — with `circuit_breaker.enabled = true`, an upstream whose breaker was open ended a Maven download, a Docker manifest or a Docker blob with `503`, although the next configured upstream would have served it; Maven also kept one breaker for all of `maven.proxies`, so a dead first upstream opened it for the others too. Each Maven upstream now has a breaker of its own, keyed `maven:<upstream URL>` like Docker, PyPI and npm (the `nora_circuit_breaker_state` and `nora_circuit_breaker_rejections_total` series move from `registry="maven"` to `registry="maven:<url>"`; match `registry=~"maven(:.*)?"`; `[circuit_breaker.overrides.maven]` still applies to every Maven upstream). An upstream whose breaker is open is skipped and the next one asked. When none serves, an upstream's `404` decides as before; otherwise the answer is the `503` with `Retry-After` it was, and a cached copy that could not be revalidated is served stale instead, as when the upstream fails. A Docker name bound to one upstream through `namespaces` has no next upstream and still gets `503`.
- **The Terraform module download goes through the circuit breaker (#1202)** — `GET /terraform/v1/modules/{ns}/{name}/{provider}/{version}/download` asked its upstream with a bare HTTP client, past the `terraform` circuit breaker that every other Terraform path reports to: an open breaker did not stop module downloads (each one waited on a dead upstream and answered `502`), and a failing download never counted toward opening it. The download now reports to the breaker: an open breaker answers `503` with `Retry-After` without asking the upstream, a 5xx, network error or timeout counts as a failure, and, as on the other Terraform paths, a 5xx or a network error is retried once before NORA answers. A `4xx` is still `404`, and a reply without `X-Terraform-Get` is still `502`. `terraform init` honours the `Retry-After` of a `503`, so with the breaker open it waits about 30 seconds before it fails, as it already did on the other Terraform paths.
- **Registry reads and writes are rate limited separately, as documented (#1205)** — every registry request, a `cargo` download or a sparse-index read as much as a push, spent the `upload_*` bucket, while `general_*` only added a second limit to `/api/tokens`, so raising `NORA_RATE_LIMIT_GENERAL_*` did nothing for the 429s of a cold `cargo install` or `dotnet restore`. Now writes (PUT, POST, PATCH, DELETE) spend `upload_*` and reads (GET, HEAD, OPTIONS, and npm's audit POST) spend `general_*`, each its own bucket per client, so reading hard no longer starves a client's own publishes, nor the other way round; auth routes answer to `auth_*` alone. The `general_*` defaults rise from 100/s, burst 200 to 1000/s, burst 2000. Until 1.5 a read gets the larger of `general_*` and `upload_*`, setting by setting, so a configuration that kept `general_*` below `upload_*` — the helm chart's 100/200, the documented presets, an `upload_*` raised to cure read 429s — reads no harder than before, and NORA warns at startup; from 1.5 reads are limited by `general_*` alone. `Rate limits enforced` in the startup log now reports `write_*` and `read_*` in place of `upload_*` and `general_*`.
- **A Terraform registry module installs through NORA (#1209)** — NORA answered every module download with `X-Terraform-Get` rewritten to its own `…/source` endpoint, and neither kind of source survived that with the Terraform CLI: a `git::` source (most public modules on registry.terraform.io) was fetched from its repository address as a plain web page, which NORA served as `application/zip` and cached for a year (`error downloading …: no source URL was returned`), and an archive source lost what tells go-getter it is an archive (`XML syntax error … U+001F`). Now an HTTP source that names an archive — an extension such as `.tar.gz` or `.zip`, an `archive=` parameter, or a GitHub codeload URL — is answered as `…/source?archive=<kind>` with its `//subdir` kept, and downloaded and cached through NORA as before; what the source answers is served and cached only when it is an archive (otherwise `502`). A `git::`/`hg::` source, or an HTTP address that names no archive, is answered unchanged and Terraform fetches it itself, so the client needs access to the git host; serving git sources from NORA for air-gapped networks is #1213. A source address stored by an earlier release for a git module is no longer used: the upstream is asked again.

### Security
- **A Docker push under a registry host or an upstream prefix wrote another repository (GHSA-wh2m-j55g-27ch)** — the host or prefix was dropped from the name a hosted push was stored under, while the write permission (OIDC `namespace_scope`) was checked on the name as pushed. A push to `quay.io/org/img` replaced the tags of `org/img` and answered for it, and an identity whose scope allowed a host-like first segment could overwrite a repository outside its scope. A push is now stored under the name it was pushed as; see Changed.

## [1.4.3] - 2026-10-27

### Added
- **Connection limits in `[server]`** — `header_read_timeout` (`NORA_HEADER_READ_TIMEOUT`, 30 s: the time a client has to send a request head, and for HTTP/2 to open its first stream), `keep_alive_timeout` (`NORA_KEEP_ALIVE_TIMEOUT`, 120 s: how long an idle connection, or an HTTP/2 connection without streams, waits before it is closed) and `max_connections` (`NORA_MAX_CONNECTIONS`, 4096: past it new connections wait in the listen backlog; keep it below the open-file limit). A `keep_alive_timeout` of 90 s or less starts with a warning: a reverse proxy keeping idle backend connections longer (traefik 90 s, nginx 60 s) would send requests into connections NORA is closing.
- **`server.maintenance_stall_secs` and background-task metrics** — `server.maintenance_stall_secs` (`NORA_MAINTENANCE_STALL_SECS`, 300 s, at least 90) is how long the maintenance loop may go without a finished tick before `/health` answers `503`. `nora_task_panics_total{task}` counts panics of long-lived background tasks and `nora_maintenance_timeouts_total` the maintenance ticks cut at their deadline, both exported from start at `0`; `deploy/prometheus-rules.yml` gains a `NoraTaskPanic` alert. See `MONITORING.md`.

### Changed
- **An OIDC provider without `audience` stops the start** *(Action may be needed)* — a provider in `[[auth.oidc.providers]]` without `audience` used to start without a warning and accept a token whatever its `aud` (see Security). NORA now refuses to start with it, with an error naming the provider and exit status 78, which the packaged systemd units do not restart into, and refuses a SIGHUP reload that brings one in. Before upgrading, give every enabled provider the `audience` its CI jobs request (`core.getIDToken('nora')`, GitLab `id_tokens: … aud:`), or set `any_audience = true` where no nameable `aud` exists: it accepts any `aud` and warns at every start. A rollback to 1.4.2 with `any_audience` in the file warns about an unknown key, or does not start under `NORA_CONFIG_STRICT=true`.
- **`nora import` imports PyPI and NuGet packages as hosted** *(Action may be needed)* — an import from Artifactory or Nexus skipped every PyPI and NuGet artifact and still marked the repository finished, so migrated names were answered by the public upstream (see Security). PyPI files and `.nupkg` files are now stored as an upload stores them and make their project or package hosted: its index, versions and dates are built from what NORA holds and no upstream is asked for the name; a store that cannot list those records answers `503` rather than hand the name to the upstream. Run the import again after upgrading: a PyPI or NuGet repository that 1.4.2 or older marked finished is walked again, with nothing to delete first, and the run after it transfers nothing. An imported PyPI project lists and serves only the files imported or uploaded to it: a file cached from an upstream under its name, or uploaded by 1.4.2 or older, is not served until it is uploaded again.
- **Token lifetimes are capped** — every mint route (`POST /api/tokens`, `POST /api/v1/admin/tokens`, the web UI) now grants at most 3650 days, and a token minted by an OIDC identity lives no longer than its provider's `max_token_lifetime_secs` or what is left of its JWT, to the second, and a JWT with nothing left mints no token. Before, `ttl_days` was taken as asked (see Security). The answer of a mint carries `expires_in_secs`, the lifetime granted; `expires_in_days` stays, rounded down. Every mint leaves one `token_mint` audit entry with the actor, the owner, the role and the lifetime, never the token.
- **The password lockout counts per account, and a client is one address on a dual-stack listener** — the lockout counted wrong passwords per client address, so behind one NAT a few wrong passwords for one account locked every account out, and any login from it cleared them all. It now counts a username at an address; an address is still held for every username after ten accounts' worth of wrong passwords, which a login does not clear. Only passwords count: an API token sent as the Basic password, or over Bearer, is still verified during a lockout, and a valid credential refused with `403` is not counted. On `NORA_HOST=::` (the image default) an IPv4 peer arrived as `::ffff:a.b.c.d` and missed `trusted_proxies`, so every client behind a loopback proxy shared one lockout and one rate-limit bucket; addresses are now IPv4 wherever they are read. `X-Forwarded-For` from a peer outside `trusted_proxies` is still ignored, now with one warning naming the peer.
- **`/health` answers 503 when the server can only be fixed by a restart** *(Action may be needed)* — a request handler that panics now answers `500` and the server keeps serving (see Security), and every long-lived background task runs under a supervisor that logs `background task panicked`, counts it in `nora_task_panics_total{task}` and restarts the task after a backoff. `/health` answers `503` with `failing_task` when a task keeps panicking, or when the maintenance loop has finished no tick for `server.maintenance_stall_secs` (300 s); a tick waiting on a storage that does not answer is cut and fails `/ready`, not `/health`. A panic of the audit writer ends the process with exit status 70. Kubernetes restarts on the liveness probe; under Docker without Swarm, or systemd, a `503` restarts nothing by itself — add an autoheal watcher or a timer running `nora healthcheck || systemctl restart nora`.
- **npm tarballs come only from where the upstream's packument says** — a tarball is fetched only for a version the upstream's packument lists, at the link it names; a version it does not list is `404` with no request for the tarball. A redirect on the upstream's origin is followed with its credential; one to another origin (GitHub Packages keeps files on a storage host) is followed without it, at most ten redirects for the whole chain within one `npm.proxy_timeout`, the eleventh is `502`. A `proxies` entry bound to scopes answers their metadata only from its own origin: a redirect off it is `502`. A version whose tarball lies on another host is left out of the documents NORA serves, with `latest` falling back to the highest release still listed; a tarball a GitLab instance-level endpoint keeps under its project, on the upstream's origin, is served through NORA.
- **Cache hits cost more CPU** — the provenance and integrity checks this release adds run when cached metadata is served, and for npm the cost grows with the size of the document. Measured on cache hits of a release build: p95 of a large packument such as `react` (about 7 MB) went from about 10 ms to about 16 ms and `express` from about 2.0 ms to 3.3 ms; other packuments stay under 2 ms. On a mixed load, throughput, error rate and memory did not change; a small cached response such as a manifest, served at saturation, reaches about 9 % fewer requests per second.
- **Rolling back to 1.4.2 with the new `[server]` keys** — 1.4.2 does not know `header_read_timeout`, `keep_alive_timeout`, `max_connections` and `maintenance_stall_secs`: it warns and ignores them, but under `NORA_CONFIG_STRICT=true` it refuses to start (exit status 78). Remove them from `config.toml` before a rollback, or set them through their environment variables (`NORA_HEADER_READ_TIMEOUT` and the others), which 1.4.2 does not read.

### Fixed
- **A stored Docker blob is verified before its last byte goes out (#1169)** — a blob served from storage was hashed as it streamed and its digest checked when the reader reached the end, but with `Content-Length` declared hyper stops reading once that many bytes are out, so the check never ran: a blob whose bytes changed on disk reached the client as a complete `200`. Docker clients reject such a layer by its digest; curl and scripts did not. Stored blobs, and blobs served while a fill is in flight, now go through the verifying stream raw and Hugging Face files use: the last frame is held back until the digest is checked, so a mismatch ends the body one frame short and is logged.
- **A revoked token stays revoked** — a revoke that landed while the `last_used` flush or the legacy-hash migration was rewriting the token file could be undone by that rewrite, and a verify that read the file just before the revoke could put the token back into the verify cache. Rewrites and removal of a token file now hold one lock, a rewrite skips a file the revoke removed, and a verify caches its result only if no revoke came in since it read the file.
- **Readiness tells a full, read-only or silent store from a slow one** — `/health` and `/ready` no longer touch storage: they serve the verdict of the last maintenance tick (every 30 s), and a verdict older than 150 s counts as unreachable. On an object store the tick asks for the first page of a listing instead of listing the whole bucket, so a large bucket no longer keeps `/ready` at `503`; the store's size is counted apart. On the local disk the write probe creates a new file each time and passes only when the create, write, fsync and removal all do, so a read-only remount or a full disk turns `/ready` to `503` within one tick instead of passing on a file left from an earlier probe. A store that does not answer by the tick's deadline turns `/ready` to `503` when the tick is cut.
- **The quarantine counts from NORA's first fetch without trusted dates** — with `trust_upstream_dates` off, npm, pub, Cargo, Go, Conan, PyPI and NuGet handed the digest quarantine the age of cached metadata (when NORA last wrote a packument, listing or registration), so metadata cached a month ago let a file first fetched now pass as mature. The quarantine now counts from the first fetch, as documented; release age is unchanged. A NuGet version is dated by the cached registration that lists it, and is undated, so counted from NORA's first sight, when none does.
- **A proxied PyPI file must match the `sha256` its index gives** — a file whose bytes have another digest is refused with `502` and not cached; once cached, NORA would have listed it with its own digest and the next install would have accepted it. A file the index gives no digest for is served as before.
- **Smaller fixes** — npm tarball links an upstream writes under the other scheme of its own host (an https registry behind a TLS terminator writing `http://`) are rewritten under NORA instead of sending the client past it; a RubyGems file name longer than any NORA serves is answered `400` before it is parsed, and parsing one of the longest servable length takes linear work; loading an htpasswd file warns once with the names of users whose hash can never match (a scheme other than bcrypt, an empty hash, a cost out of range), never the hashes.

### Security
- **A package could be served under a name it did not own (GHSA-54qr-w49h-mgfq)** — provenance was not always bound to the bytes and the origin a package was served from. An npm publish could store a tarball for a version it did not publish; a package NORA hosted could still be fetched from the upstream; a failure partway through an import or an upload could leave a file the upstream had served marked as the project's own; a Maven import skipped a coordinate the upstream cache already held, leaving those bytes in place of the source's; and an import from Artifactory or Nexus skipped every PyPI and NuGet package, so their names were answered by the public upstream. Each lets a foreign package be served under a trusted or internal name. A publish now stores only the tarballs of the versions it publishes, a hosted name is never asked of an upstream, a name is hosted before its first file and owns only what was stored, a record is written only after its file and digest, and an imported Maven artifact replaces any object under its key that is not pinned to the source's digest.
- **OIDC tokens were accepted without an audience check (GHSA-54qr-w49h-mgfq)** — a provider configured without `audience` accepted a token whatever its `aud` claim, so a token the same issuer minted for another service (GitHub Actions has one issuer for every repository) authenticated to NORA, and nothing was logged. Such a provider now stops the start and is refused on reload; see Changed.
- **A storage read error produced wrong but successful answers (GHSA-54qr-w49h-mgfq)** — when NORA could not read its own copy of a package's metadata or integrity data (an error, not a missing key), it could answer with a PyPI index link without its `#sha256=`, an npm version, tag or field left out, `403` for an internal package or `404` for one that exists — a client could install without verification or resolve an internal name elsewhere. These cases now answer `503` (`500` on an integrity violation), the upstream is not asked and no digest is left out, across npm, PyPI, NuGet, Terraform, CPAN, Conan, RubyGems and the other formats.
- **Token mints were not held to a lifetime ceiling (GHSA-54qr-w49h-mgfq)** — `POST /api/tokens` and `POST /api/v1/admin/tokens` passed `ttl_days` to the store unchecked: a large value made a token that never expires and a larger one wrapped around to a few hours; a token an OIDC identity minted could outlive its JWT, even one already expired within the clock leeway. Every mint route now takes its lifetime from one rule (see Changed) and is audited.
- **A release-age quarantine tightened by a reload was not applied (GHSA-54qr-w49h-mgfq)** — for PyPI and NuGet a `min_release_age` rule a SIGHUP reload brought in did not ask for release dates, so a fresh version the reloaded policy should withhold was still served. The rule now applies from the reload on, and a reload that changes `quarantine` or `quarantine_ttl`, which apply after a restart, logs a warning naming them.
- **Bad passwords could make good logins pay bcrypt again (GHSA-54qr-w49h-mgfq)** — repeated or concurrent checks of one Basic credential each ran bcrypt, and a flood of wrong passwords could keep an accepted one from being remembered; a route served without credentials, such as `/metrics`, ran bcrypt for a Basic header too. An unauthenticated client could use this to burn CPU and slow logins. Accepted and refused verdicts are now remembered apart, concurrent checks of one pair run bcrypt once, bcrypt runs off the async workers, and an open route never runs it.
- **Connections without a request were held open indefinitely (GHSA-54qr-w49h-mgfq)** — an HTTP/1 connection that never finished its request head, and an HTTP/2 connection that opened no stream or went idle after one, were kept open with no deadline, so an unauthenticated client could exhaust connections. A connection now has `server.header_read_timeout` (30 s) for its request head; an HTTP/2 connection must open its first stream within it and is closed with `GOAWAY` after `server.keep_alive_timeout` (120 s) without one — keep-alive pings do not extend it — and `server.max_connections` bounds open connections. See Added.
- **An upstream URL rewrite could point a client at another host (GHSA-54qr-w49h-mgfq)** — the npm, Ansible Galaxy and pub rewrite of the upstream's URLs into NORA's was a plain substring replace, so it also fired where the upstream URL was only a prefix of a longer host, path segment, port or userinfo (`https://<upstream>.attacker.example/…`); depending on the replacement, the result led to another host or to a mangled path on NORA. The rewrite now replaces only where the upstream's URL ends, in the plain and the JSON-escaped form, and an npm version whose tarball lies outside the upstream is left out of the documents NORA serves. NuGet was not affected.
- **A panic ended the whole process (GHSA-54qr-w49h-mgfq)** — release builds used `panic = "abort"`, so any panic reachable from a request or a background task stopped the server for every client. Release builds now unwind: a panic answers its request with `500` and the server keeps serving, and a long-lived background task is restarted (see Changed).
- **Upstream credentials were written to the quarantine ledger (GHSA-54qr-w49h-mgfq)** — the quarantine ledger (`quarantine.jsonl`) recorded the upstream URL with its userinfo in clear (`https://user:pass@host/…`), readable by anyone who can read the ledger or its storage. It now records `https://***@host/…`, and a ledger an earlier release wrote is rewritten masked on the first start. Copies of the ledger taken before the upgrade still hold the credential; rotate it if they could be read.
- **An npm upstream's credential could follow a tarball redirect to another host (GHSA-54qr-w49h-mgfq)** — a tarball was fetched with the upstream's credential (`proxy_auth`, or a scope's token) through a client that dropped it only on a hop to another host or port, so when the upstream redirected a tarball to a storage host that redirected again within itself, that second hop carried the credential to the storage host. The credential now goes only while every hop is on the origin of the tarball URL (see Changed). If an npm upstream with a credential redirected its tarballs to another host, rotate the credential.

## [1.4.2] - 2026-10-25

### Changed
- **A provisioned repository signing key must be Ed25519** *(Action may be needed)* — NORA signed rpm/deb indexes with whatever key it found at `signing.key_path`, including RSA and ECDSA keys, whose secret arithmetic runs through dependencies that are not constant-time (`rsa`, `crypto-bigint` 0.5). A key at that path whose primary key is not Ed25519 now stops the server from starting with an error naming the algorithm and exit status 78, which the packaged systemd units do not restart into (a key file that does not parse stops the same way; one that cannot be read keeps exit status 1), and the file is left as it is; a key NORA generated itself is Ed25519 and is unaffected. If you provisioned your own RSA or ECDSA key, replace it with an Ed25519 one (or remove the file to let NORA generate one) and re-distribute the public key to clients before upgrading. With that, RUSTSEC-2026-0387 (`crypto-bigint`) does not apply to NORA and is recorded as an accepted exclusion in `SECURITY.md`.

### Security
- **`webpki-roots` 1.0.9 → 1.0.11 and `rustls-webpki` 0.103.15 → 0.103.16 (eMudhra distrust, RUSTSEC-2026-0382)** — reqwest is built with `rustls-tls`, so upstreams are verified against the roots compiled in from `webpki-roots`, not the system store. 1.0.9 still trusts `emSign ECC Root CA - G3`, the root above the revoked `EM DV TLS CA - G3B` intermediate, so an upstream (or a man in the middle) presenting a certificate from that chain was accepted. 1.0.10 removes the emSign G3 root, 1.0.11 also removes `emSign Root CA - C1` and `emSign ECC Root CA - C3` (Mozilla bug 2083709). `rustls-webpki` 0.103.16 fixes certificate verification accepting distrusted intermediates (RUSTSEC-2026-0382), which `cargo audit` flags against 0.103.15. Lock-only bumps, no code change. Fixed by @obervinov.
- **tokio 1.53.3 (RUSTSEC-2026-0386, #1173)** — `tokio::io::unix::AsyncFd` constructors that accepted any file descriptor are deprecated upstream as an I/O-safety violation; NORA does not construct `AsyncFd` itself, and 1.53.3 is the patched release in the same minor line. Lock-only.
- **A request path that still holds a percent sign after one decode is refused at the edge (GHSA-4pcp-mwwr-fjj6)** — a raw `%25` in the request path is an encoded percent sign: the name a handler validated after the router decoded the path once still carried a `%XX` that a later decode resolved — when NORA built an upstream URL, or at the upstream server itself — which could re-introduce `..`/`/` past the name and path checks, or let a blocked or internal name through. A registry path never carries a literal `%`, so an edge check now answers `400` for any path that still holds a `%` once decoded — `%25` at any depth, or a `%` that opens no `%HH` escape — before authentication and before any handler, for every format and method, over HTTP/1.1 and HTTP/2; the null-byte check keeps precedence. A singly encoded path (`%2F`, `%40`, `%2e`) is handled as before. No configuration change.

## [1.4.1] - 2026-10-20

### Fixed
- **A write without a digest leaves no pin of the bytes it replaced (#1154)** — on local storage, a file stored without a digest (and a copy of an unpinned source) kept the pin of the bytes it replaced, so a later read of the new bytes failed its integrity check; the object store already dropped the pin. Both backends now agree, a tombstone that cannot be written fails the write, and a Docker blob upload pins the blob to the digest it was checked against.
- **A ranged answer serves the version its headers describe (#1153)** — a raw download took its ETag from one read and the bytes of a range from another, so an overwrite in between answered `206` with the old ETag over the new bytes and a client resuming with `If-Range` spliced two versions. A range is now served only from an object of the size the caller described and, for raw, the version its ETag names; otherwise the whole object is served from the first read. On local storage a read takes the body and its pin of one version.
- **The version check and the staging-directory test run on macOS (#1155, #1156)** — `scripts/pre-commit-check.sh` needed GNU grep, and a test assumed a case-sensitive file system.

### Security
- **Registry answers are inert in a browser, and UI links are encoded (GHSA-mv9j-vg66-3mr2)** — registries answered stored and proxied files with the type the format gives them and without a sandbox policy (only raw sent one), so a document a browser renders — a Maven `.pom` or `.xml` with a stylesheet, RPM metadata, a NuGet `.nuspec`, an upstream's `text/html` relayed for a Docker manifest or an npm audit — could run script on NORA's origin; UI directory and version pages put stored paths into link attributes and an inline `onclick` without encoding them, and some date columns, including an image's creation date and upstream release dates, were not escaped. Every answer of the registry routes now carries `Content-Security-Policy: sandbox` (package clients do not read it; the UI's own pages keep their policy), and UI links are built from URL-encoded path segments with escaped attributes.

## [1.4.0] - 2026-10-19

### Added
- **Hugging Face Hub pull-through proxy (#579)** — opt-in with `NORA_HF_ENABLED=true` (`[hf] enabled = true`); `NORA_REGISTRIES_ENABLE=all` leaves it off. With `HF_ENDPOINT=http://nora:4000/hf`, `hf download`, `hf_hub_download` and `snapshot_download` fetch public models through NORA: model info, revisions and tree listings on every request, and files through the Hub's redirects, which NORA follows itself so no client request leaves for the Hub or its CDN — only to the upstream's origin and, over https, to its CDN hosts (`[hf] cdn_hosts`, default `hf.co` and `huggingface.co`); a redirect elsewhere is a 502. Files are cached per repository by the digest the Hub names them by (the sha256 of an LFS file, the git blob sha1 of a regular one): every file is checked against that digest on the way in, with its last chunk held back until it matches, and a weight file that does not change across commits is downloaded once. The Hub's answer that names the commit is asked on every download, so `main` never goes stale. Xet is never proxied or advertised: `xetHash` is removed from metadata and Xet headers and links never reach the client, so downloads stay on plain HTTP. Curation names a download by its repository id and its commit, and an alias (`gpt2`) by its canonical id too (`openai-community/gpt2`); `curation.min_release_age` with hf enabled is refused at start. Cached files count toward `[gc] proxy_cache_max_bytes`, and retention rules that name `hf` prune them (a `*` rule does not). Measured with huggingface_hub 0.36.0, 1.0.0, 1.33.0, 2.0.0, 2.1.1 and 2.2.0. Not in this release: datasets (501), private and gated repositories (a client's token is never sent upstream), uploads, and serving while the Hub is unreachable.

### Changed
- **Reproducible builds: `--locked` everywhere, Swagger UI vendored (#1104)** — the Dockerfile dropped the `fuzz` workspace member with `sed`, which rewrote `Cargo.lock` and meant no build could pass `--locked`, so a `Cargo.toml` change merged without its lock update was re-resolved silently at image build time; the fuzz manifest is now copied (corpus stays out) and every cargo build, clippy, test and tarpaulin run in the Dockerfile and CI passes `--locked`. `utoipa-swagger-ui` now uses the `vendored` feature: the Swagger UI bundle served at `/api-docs` comes from a crates.io crate checksummed in `Cargo.lock` instead of a build-time GitHub download with no digest check. Contributed by @clain23.
- **Swagger UI served from files in the repository (#1125)** — `/api-docs` served Swagger UI through `utoipa-swagger-ui`, whose build unpacks the release zip with the `zip` crate; on 2026-10-16 every `zip` release but 9.0.3 was yanked, so anything that resolves dependencies afresh failed, `cargo install nora-registry` without `--locked` among them. NORA now serves the same Swagger UI 5.17.14 files itself, byte for byte as the `swagger-ui-dist` package ships them, under the same paths and content types; `utoipa-swagger-ui`, `zip` and eight more packages leave the build. The source maps and unused bundles embedded before are gone, and the release binary is about 9.5 MB smaller.

### Deprecated
- **`curation.mode` left at its default with proxy registries enabled is deprecated (#1135)** — such a configuration serves every upstream package unchecked. NORA still starts, but now logs a warning on every start naming the proxy registries, and `nora_config_deprecated{reason="curation_mode_implicit"}` is 1 so an alert can see it. From 1.5.0 it stops at startup: set `curation.mode` (`NORA_CURATION_MODE` or `[curation] mode`) to `off` to keep serving upstream packages unchecked, or to `audit` or `enforce`. An explicit `off` logs that upstream packages are served unchecked.

### Fixed
- **Dashboard uptime shows days (#1028)** — a registry up for a week read `171h 12m` because the uptime formatter only ever printed hours and minutes; it now adds a day component when there is one (`7d 3h 12m`) and leaves it off below a day (`0h 12m`), with the day/hour/minute units localized alongside the rest of the dashboard. The 5-second live-refresh script recomputes the same value with the same localized units and the same arithmetic, so the server-rendered and polled displays no longer disagree. Fixed by @0x62ash.
- **Keep reachable OCI referrers during Docker GC (#1079)** — follow repository-scoped index and subject graphs, retain Docker schema 1 and OCI artifact blobs, and skip the Docker sweep when a present manifest cannot be read or parsed (the GC CLI then exits nonzero). A child an index lists but storage does not hold — a platform a pull-through cache never fetched — does not stop collection, and a blob stays protected within the grace window from the moment it is mounted into a repository until its referencing manifest lands. Fixed by @mludolph.
- **A per-registry `min_release_age` applies without a global one (#1098)** — the minimum-release-age filter was built only when `curation.min_release_age` was set, so `[curation.npm] min_release_age = "3d"` (or `NORA_CURATION_<REGISTRY>_MIN_RELEASE_AGE` for npm) on its own was dropped without a word: enforce mode refused to start with "no active control is configured", and with any other control NORA started and served packages younger than the configured age. The filter is now built when the global value or any per-registry value is set; the global value is the default for registries without their own, and a registry's own value wins in its registry. At startup a per-registry value is an active control in enforce mode when it applies; on an enabled proxy registry it needs a quarantine of that registry — `curation.<registry>.quarantine` or the global `curation.quarantine` — since a quarantine on another registry holds none of its downloads. A value that could never apply is refused naming its key: rpm and deb downloads are not checked by name or release date, and cpan downloads carry no release date. A value on a disabled registry is reported as unused and is not counted as a control. Every startup rule on `min_release_age` — this one, the global one (#741) and the Hugging Face one — now judges the registries the server mounts, however they are enabled (`NORA_REGISTRIES_ENABLE`, `[registries].enable` or a registry's own flag): before, they read the per-registry flags before the enable-set was applied, so a registry left out of the set was judged as enabled and one added by it as disabled, and `NORA_REGISTRIES_ENABLE=all,hf` with a global `min_release_age` started. `NORA_HF_ENABLED`, `NORA_RPM_ENABLED`, `NORA_DEB_ENABLED` and `NORA_CPAN_ENABLED` beside an enable-set are now warned about like the other per-registry flags. Configurations that start on 1.3.6 and stop on this release, each naming the key: a `min_release_age` for rpm, deb or cpan; a per-registry value on an enabled proxy registry without a quarantine of that registry (1.3.6 ignored such a value without a global one, and beside a global one accepted a quarantine on any registry); a global `min_release_age` without a quarantine while an enable-set mounts proxy registries whose own flags are off (`NORA_REGISTRIES_ENABLE=all` with `[npm] enabled = false` and the like); a global one with Hugging Face mounted by `all,hf`; and `curation.require_integrity` without `curation.allowlist_path` — the allowlist is its only reader, so it held nothing, and in enforce mode it counted as the one active control. One starts that 1.3.6 refused: a global value with only hosted registries mounted, raw among them, whose uploads it holds by their own date. With only a global value, `curation explain` and the startup log read as before. Hugging Face has no curation section of its own, so a setting for it — `[curation.hf]` in the config file, or `NORA_CURATION_HF_MIN_RELEASE_AGE`, `NORA_CURATION_HF_QUARANTINE` or `NORA_CURATION_HF_QUARANTINE_TTL` — stops startup with the reason instead of being ignored; Hugging Face models are held by repository id and commit in the allowlist and blocklist.
- A scheduled GC or retention pass that takes files out of the store (orphans, metadata phantoms, files evicted by `[gc] proxy_cache_max_bytes`, retention keys) marks the repository indexes stale, so the dashboard and `/api/ui/stats` count what is on disk right after the pass. They used to count the deleted files until a restart or the next write to that registry. A dry run changes nothing. `nora_artifacts_total` and the per-registry `nora_storage_bytes` were set every 60 seconds from the repository index without rebuilding it, so after a restart they read 0, and after a write or a GC/retention pass they kept the old numbers until someone opened the dashboard or `/api/ui/stats`. The 60-second update now first rebuilds the index of each enabled registry that a restart, a write or a cleanup pass marked stale — one listing of that registry — and then sets the gauges; a registry nothing touched is read from memory with no storage request. The `GC scheduler: done` line counted only orphans in its `deleted` and `bytes freed`; it now also names the files and bytes evicted by `[gc] proxy_cache_max_bytes`, separately. A scheduled retention pass with `dry_run = true` wrote a `retention-apply` entry to `audit.jsonl` although it deleted nothing; it now writes `retention-dry-run` with the bytes an applied pass would free, and a pass that deletes still writes `retention-apply`. A dry GC pass logs what it would free and evict instead of "bytes freed".
- **Docker tag list no longer shows pull-statistics files as tags (#1132)** — once a pulled image's download count had been saved, `GET /v2/<name>/tags/list` returned a phantom tag next to the real one (`{"tags":["1.0.0","1.0.0.stats"]}`), because the tag listing skipped `.meta.json` files but not the `.stats.json` file that holds the pull count. Every place that lists Docker tags (the tags API, delete by digest, retention, the web UI and the repository index) now asks one check: a file under `manifests/` is a tag only if its name is a valid tag and it is not a metadata or statistics file. Pull counts are still read from the statistics file as before; tags such as `a.meta.b`, which were hidden by the old filter, are now listed, and a `sha512:` digest copy is no longer counted as a version in the UI.
- **A Hugging Face download no longer decides curation for the same commit twice (#1133)** — when a download found the file in the cache just as another download was committing it (the file was already in place but its integrity pin was not yet recorded), NORA correctly fetched the file from the upstream again, but it ran the curation check for that file's commit a second time on the second fetch, so the curation `allowed` counter and the audit log recorded one extra decision for that one download. A commit that curation has already let through for a request is now not decided again during that request; the repository and the commit are each decided once, whether the file is served from the cache, fetched from the upstream, or fetched again after an unreadable cached copy.
- **npm retention keeps the surviving versions of a proxied package installable (#1139)** — a `keep_last` or `older_than_days` rule that removed a cached tarball of a proxied package rebuilt its packument from the per-version documents that only published packages have, so the packument came back with `versions: {}`; with the upstream unreachable, `npm install` of the version retention kept failed with `ENOVERSIONS`. Retention now edits the cached upstream packument instead: the versions it removed are dropped, every other version keeps its upstream document (`dist.tarball`, `shasum`, `integrity`), a dist-tag pointing at a removed version is dropped and `latest` is re-pointed at the highest version left, and the stored upstream validators are cleared so the next revalidation fetches the full document. A package with published versions is regenerated from them as before, including when it also has tarballs cached from the upstream.
- **npm release age no longer restarts at every packument refetch (#1140)** — with `min_release_age` set and upstream dates not trusted (`NORA_TRUST_UPSTREAM_DATES=false`, the default), an npm version's age was the modification time of the cached packument, and every refetch after `NORA_NPM_METADATA_TTL` (300 s by default) rewrote that file — on a 304 too. A package that clients asked for more often than the minimum age never matured: `npm install` was refused with "package is 0h old" indefinitely. NORA now records, per package, when it first saw each version listed in an upstream packument, and the age of a version counts from that moment: a refetch, 200 or 304, keeps it, and a version the upstream adds later starts at zero. The record sits in storage next to the cache (local and S3 alike), survives restarts, and is carried by `nora backup` and `nora migrate`; a packument cached before the upgrade starts the versions it lists at its last write time. A version no fetched packument has listed is judged as before, and the quarantine first-seen clock and trusted upstream dates are unchanged.
- **A delete on local storage no longer strips the pin of a copy written at the same moment (#1144)** — a delete removed the file and then, after an await, its integrity pin, so a write of the same key that landed between the two steps lost the pin it had just recorded and the new copy was stored unpinned: the Hugging Face cache fetched it again, and other readers served it without checking it. The delete now holds the key's commit lock across both steps, as a write does. Object storage keeps the pin with the object and was not affected.
- **A Docker client prints the reason of a curation refusal (#1151)** — on `/v2/` a curation refusal answered `403` with NORA's refusal body only, which Docker clients cannot read: `docker pull` printed `error parsing HTTP 403 response body: no error details found` and the reason was visible only inside a raw dump. The refusal now also carries the OCI distribution error the protocol requires (`{"errors":[{"code":"DENIED","message":"blocked by policy: <reason>","detail":…}]}`), so `docker pull` and skopeo print `denied: blocked by policy: …`. Every field of the refusal body and the `X-Nora-*` headers stay where scripts read them; other registries' bodies do not change.

### Security
- **A published crate's sparse index is never replaced by an upstream's (GHSA-5pr2-xx8w-79jc)** — with `cargo.proxy` set (the default, crates.io), a crate published to NORA had its index fetched from the upstream again once it was older than `cargo.metadata_ttl` (300 s by default), and the answer cached over it: a crate of the same name on the upstream replaced the published one for every client. A crate with versions published here is now served only from its own entries, and no upstream is asked for it; a download of a version it does not have is `404`, and nothing is fetched or stored (an upstream's bytes stored beside the published ones were listed as a version, and a `keep_last` retention rule could delete the published version in their favour). Copies an older release already stored beside a published crate are left for the operator to delete. NORA keeps its copy of an upstream's index at a key of its own, so publishing a name the upstream also has goes through and never imports the upstream's versions. **Action may be needed:** a first `cargo publish` over a stored index that an older release left without per-version entries beside it — an upstream crate it cached, or a crate published to NORA before per-version entries — is refused with 409 naming the key. If it is a cache, delete the key and publish again; if it is your own crate, set `NORA_CARGO_IMPORT_EMBEDDED=<name>` (comma-separated): NORA then serves that stored index as the crate's own and imports it at the next publish. **Rollback to 1.3.x:** published crates keep working; an upstream crate first fetched by 1.4.0 is fetched again by 1.3.x (its copy lives at a key 1.3.x does not read); do not run 1.3.x retention with a Cargo rule on the store, because it deletes the per-version entries (the defect fixed above).
- **`-` and `_` name one Cargo crate, as on crates.io (GHSA-5pr2-xx8w-79jc)** — with `my-crate` published to NORA, a dependency written `my_crate` was looked up under that exact spelling, found nothing local and was fetched from the upstream, where anyone could have registered it. Another spelling of a published crate is now refused (`404` on the index and on downloads, naming the published spelling) and never asked of an upstream, and publishing it is a `409`. NORA records each crate's spelling under `cargo/_names/` once its first publish succeeds; for crates published before 1.4.0 the records are written at startup, before the server accepts requests (one listing of the published entries), and GC removes a record with its crate. Where both spellings of a name were already published, each keeps serving and accepting its own versions; a record naming a spelling that is no longer published decides nothing, and a published spelling of the name is looked up instead. NORA no longer asks an upstream for the release dates of a name it holds a record for. **Multiple replicas on one store:** the check that two spellings published at the same moment cannot both pass is per process. **Rollback to 1.3.x:** the records are ignored; nothing else changes.
- **Retention and GC no longer delete Cargo data they misread (GHSA-5pr2-xx8w-79jc)** — with a `keep_last` rule for Cargo (or for `*`), retention read the per-version index entries under `cargo/index-entries/` as versions of a crate named `index-entries` and deleted all but the newest: published versions dropped out of the sparse index at its next rebuild. Retention now counts only `.crate` files as versions. GC took the `.crate` files of one- and two-letter crate names for orphans (their index sits one directory higher) and deleted them; it now reads every index key of a crate, whatever the name's length.
- **A pushed Docker tag answers its tag, also after a pull through the proxy (GHSA-5pr2-xx8w-79jc)** — a tag that had been pulled through an upstream before a local push kept answering with the upstream's manifest: the proxied copy was read first and the push did not remove it. A push now records itself in the tag's metadata and removes the proxied copy of that tag; a tag with a push record is answered by the pushed manifest only — also while a re-push of it is being written — and curation dates it by the push; `nora migrate-docker-keys` leaves a repository with a recorded push where it is. **Action may be needed:** a tag pushed before 1.4.0 over a tag that was already proxied stays shadowed by the proxied copy until it is pushed again.
- **A Docker manifest requested by digest has that digest (GHSA-5pr2-xx8w-79jc)** — a manifest fetched from an upstream for a digest reference was served and cached under the requested digest without comparing it with the bytes received, and a push by digest stored whatever bytes it carried. An upstream answer with another digest now counts as a failed upstream (the next upstream is tried, nothing is cached), a push by digest with other bytes is refused with `400 DIGEST_INVALID`, and a stored copy that does not hash to its digest is neither served nor counted as cached.
- **Deleting a Docker manifest that cannot be read removes nothing (GHSA-5pr2-xx8w-79jc)** — a delete of a pushed tag whose metadata could not be read (a storage error) answered `202`, removed the tag and kept the pushed manifest under its digest, still pullable by digest; a delete by digest skipped tags it could not read, which kept serving the deleted manifest. Both now answer `500` and remove nothing, as a pull does.
- **A package published to NORA is never replaced by an upstream package of the same name (GHSA-pg2g-wvgf-cxpp)** — once `npm.metadata_ttl` expired, the packument of a published package was revalidated from the upstream and replaced by the upstream's document, so a client resolving the name installed whatever the public registry had under it. A published package and a proxied one no longer share a key: a published package's packument, version manifests and dist-tags (`/<name>`, `/<name>/<version>`, `/<name>/<dist-tag>`, `-/package/<name>/dist-tags`) are answered from its own keys and never ask an upstream; what an upstream serves for a package NORA has not published is cached under `npm/<name>/upstream/`. A published packument an older release replaced with an upstream copy is rebuilt from the published versions; a published version whose document cannot be read makes the packument answer 503 instead of silently dropping it. If NORA cannot list a package's published versions, it serves the packument it assembled, or, without one, the upstream's answer for that request without caching it. Other metadata paths, such as `npm search`, are answered by the upstream and not cached (search results were cached regardless of the query). A packument an older release cached for an unpublished package is read until it is first revalidated and is never written, so a rollback to 1.3.6 still finds it. **Action may be needed:** a publish over a packument of unknown origin on a package with no published versions — an upstream package NORA 1.3.3 or older cached, or a package published to NORA 0.9.3 or older — is refused with 409 naming the key; delete the key if it is a cache, or set `NORA_NPM_IMPORT_EMBEDDED=<name>` (`[npm] import_embedded`) if it is your own package.
- **An allowlist's pinned integrity holds on the first download and on every way a stored file is served (GHSA-5pr2-xx8w-79jc)** — an allowlist entry's `integrity` (the SHA-256 pinned for a version) was checked only when the artifact came from NORA's cache; the first download from the upstream was served and cached without the check, and a `Range` request for a stored file (gems, Maven, npm, PyPI) was served before it. It is now checked before the first download is served or cached, in every format that checked it on a cache hit (ansible, cargo, conan, cpan, docker manifests, gems, go, maven, npm, nuget, pub, pypi); a range of a pinned file is served only after the whole file is checked, and the stale-copy fallbacks of CPAN and Maven (a SNAPSHOT served when every upstream fails) check it too.
- **`nora curation explain` answers what the server would decide (GHSA-5pr2-xx8w-79jc)** — explain built its own copy of the curation engine and, in enforce mode, still gave a decision for a configuration the server refuses to start with (a list that does not parse). It now uses the engine the server builds; when the server would refuse the configuration, explain says so and exits 78.
- **An empty upstream setting switches the upstream off (GHSA-5pr2-xx8w-79jc)** — `NORA_GEMS_PROXY`, `NORA_NUGET_PROXY`, `NORA_CONAN_PROXY`, `NORA_TF_PROXY` (Terraform), `NORA_ANSIBLE_PROXY` and `NORA_CPAN_PROXY` set to an empty string were read as "no upstream" by the configuration and the startup checks, but the handlers still fell back to the public default upstream (and Terraform provider files to releases.hashicorp.com). These formats now answer from storage alone when their upstream is off — search, metadata, files, and Terraform module sources stored while it was on included: a stored copy of any age is served, anything else is 404. `proxy = ""` in the config file now means the same as the empty environment variable.
- **A PyPI upstream's credential goes only to that upstream (GHSA-5pr2-xx8w-79jc)** — the Basic credential of a PyPI upstream was sent with every file download, to whatever host the upstream's index named for the file. It now goes only to the upstream's own origin (scheme, host and port), as pip scopes a credential; a file on another host is fetched without it.
- **A pub search for an internal name stays local (GHSA-5pr2-xx8w-79jc)** — a search whose query string names a package matching `curation.internal_namespaces`, in any parameter, case or spelling, now gets an empty result and is not sent to the upstream, as Conan's search already behaves.
- **PyPI release age reaches clients that read the HTML index (GHSA-5pr2-xx8w-79jc)** — without `trust_upstream_dates`, a file's date was the time NORA cached `pypi/<name>/dates.json`, and only a request for the PEP 691 JSON index cached it, so a client reading the PEP 503 HTML index (pip before 22.2) downloaded with no date at all and `min_release_age` let every such download through. A download now caches the listing itself on a cold miss, so both kinds of client get the same date; a cache hit still never contacts the upstream. The cached listing also dates only the files it names: a release published after NORA cached it used to inherit the listing's age, which made it look old to `min_release_age` and seeded the quarantine with a first-seen time a month back; it now gets no date, and the quarantine records it as first seen now. Files an upstream lists without an `upload-time`, or from an upstream without PEP 691, are recorded too, so they keep their date. A listing an earlier version cached from such an upstream names no files, and those files get no date until it is removed.
- **The client address behind a reverse proxy is read from the right of `X-Forwarded-For` (GHSA-5pr2-xx8w-79jc)** — from a trusted proxy (loopback by default) NORA took the first address in `X-Forwarded-For` as the client. A reverse proxy that appends to the header, as nginx does with `$proxy_add_x_forwarded_for`, keeps whatever the client sent at the left, so a client could choose the address the rate limiters, the failed-login lockout and the token routes keyed it by. NORA now takes the rightmost address that is not a trusted proxy, reading every `X-Forwarded-For` line in order. A proxy that replaces the header (Caddy `header_up X-Forwarded-For {remote}`) sees no change. With more than one proxy in front of NORA, list every hop in `NORA_AUTH_TRUSTED_PROXIES`, or the nearest unlisted hop becomes the client address.
- **Deleting a Docker manifest on S3 removes it (GHSA-5pr2-xx8w-79jc)** — on S3 storage, `DELETE /v2/<name>/manifests/<digest or tag>` answered 202 but left the manifest served by digest until GC removed it as an orphan. The manifest of a pushed image is stored under its registry namespace, the delete fell back to the second key only when the first answered "not found", and S3 answers a delete of an absent object with success. A delete now removes every stored copy of the manifest, and a delete of an absent object answers "not found" on S3 as it does on local storage.
- **A Docker tag may not end in `.meta` or `.stats` (GHSA-5pr2-xx8w-79jc)** — a tag's manifest is stored beside its metadata files under those names, so a push, read or delete of tag `v1.meta` reached tag `v1`'s metadata. Such references are refused with 400 on every manifest route.

## [1.3.6] - 2026-10-15

### Changed
- **mimalloc is the default global allocator (#1101)** — the `nora` binary now allocates through mimalloc (feature `mimalloc`, on by default; build `--no-default-features` for the system allocator). On the static musl build, musl's allocator takes one global lock on every allocation, which under many async workers degrades into kernel futex contention and a metastable collapse — the process burns every core while throughput falls below its own maximum. Measured on the release build: an allocation-heavy request (`tags/list`, ~63k allocations per request) at 200 rps drove the musl build to 136 rps with p99 14.4 s on all 16 cores, and a 32-worker profile collapsed at ~100 rps; with mimalloc the same load served 200 rps at p99 ~24 ms on ~4 cores and never collapsed, and light requests gained ×2.4–2.6 in peak throughput. Built with mimalloc's `no_thp` feature so idle RSS stays ~16 MB. glibc builds benefit less, since glibc's malloc already uses per-thread arenas. Fixed by @clain23.

### Fixed
- **An API token works as the Basic password without htpasswd (#1094)** — with auth enabled and no htpasswd file, the OIDC-only setup from #996, every Basic request was refused with `401 Basic auth not configured` before API tokens were checked, so `docker login`, twine and Maven could not use an `nra_` token that Bearer accepted. The Basic path now checks htpasswd when there is one and then the token store, with the same role gates (a read token gets 403 on writes, `/api/v1/admin/*` needs an admin token), 503 on a token-store failure and 401 counted toward the lockout for a wrong token. With htpasswd configured nothing changes. The OIDC-only startup line now reads `No htpasswd (OIDC-only): Basic auth accepts API tokens only` instead of `Basic auth disabled (no htpasswd); OIDC is the write path`.
- **A curation refusal's hint runs as it is, and unparsable durations stop startup (#1099)** — the 403 hint named `nora curation explain <package>@<version>`, which fails without the registry prefix the command expects; it now names `registry:package@version` (without `@version` when the request named none), quoted for a shell when the name needs it, and `curation explain` reads a scoped npm name such as `npm:@scope/pkg@1.0.0`. The docs link pointed at `docs.getnora.dev`, which has no DNS record; it is now https://getnora.dev/configuration/curation/. A `quarantine_ttl` that does not parse, such as `"30m"`, became 14 days without a word, and an unparsable `min_release_age` stopped startup only in enforce mode; every `min_release_age` and `quarantine_ttl`, global and per registry, is now checked at startup in every mode, and one that does not parse is a configuration error that names it. A duration too large to count is refused instead of wrapping into a negative or small value.
- **uv installs from a PyPI index whose files have no hash (#1100)** — NORA left the `hashes` key out of a file in the PEP 691 JSON index when it had no digest for it: a proxied upstream link without `#sha256=` (a mirror that publishes none) or a stored file without its checksum sidecar. PEP 691 requires the key on every file, and uv refused the whole index with `missing field hashes`; pip reads the HTML index and was not affected. Such a file is now listed with `"hashes": {}`.
- **OIDC: one JWKS refresh at a time, with a backoff after a failure (#1102)** — after a restart every request carrying an OIDC token ran discovery and a JWKS fetch on its own, and a failed fetch was not remembered, so under load the herd repeated until one fetch got through; when discovery timed out the fallback `{issuer}/.well-known/jwks.json` was fetched, which GitHub's issuer answers 404 (its JWKS is at `/.well-known/jwks`), and about 1000 requests were rejected in 5 minutes on one instance. Now one request refreshes the JWKS while the others wait for its result, a failed fetch with nothing cached makes the next 5 s of requests fail fast (stale keys are still served when present), and the JWKS URI from a successful discovery is reused on later refreshes.
- **`ruzstd` 0.8.3 → 0.9.1 (RUSTSEC-2026-0344)** — a crafted `.zst` input under 128 KB could make `ruzstd` allocate several gigabytes at once (a compressed block's decompressed size was not checked against `Block_Maximum_Size`), crashing the process with an out-of-memory condition — a denial of service. `ruzstd` decodes zstd-compressed rpm and deb payloads. 0.9.1 enforces the per-block output bound. Fixed by @clain23.
- **Docker pull counts no longer trip a false integrity alarm (#1114)** — a Docker manifest pull rewrote the manifest's `.meta.json` on every request to bump its download count, racing the integrity-pin read a concurrent pull performs; a reader that caught the file mid-rewrite saw bytes that no longer matched the pin, and the integrity gate logged `INTEGRITY VIOLATION` on healthy data nobody had tampered with — about 21 per 100 concurrent pulls of one manifest on the local backend, clients still receiving 200. Pulls now record counts in memory and flush them in batches to a separate `.stats.json` sidecar, so `.meta.json` is immutable after publish and the request path no longer writes it. S3/GCS carry the pin in object metadata and were not affected.
- **`rustls` 0.23.45 → 0.23.46 (RUSTSEC-2026-0346/-0347/-0348/-0349)** — four low/medium advisories in the TLS stack (client session `Debug` impls exposing secrets, buffered data after ECH rejection, unauthenticated ServerHello downgrade, unauthenticated Brotli certificate decompression up to 1 GiB). All fixed in rustls 0.23.46; a lock-only bump, no code change.

### Security
- **UI token creation binds the new token to the caller's own identity and authority (GHSA-3j8r-8wjq-9xqw)** — the UI create-token handler (`POST /api/ui/tokens/create`) took the new token's owner from a client-suppliable Basic username and its role from the submitted form without a role check, so an authenticated user could mint a token owned by another principal or carrying the admin role — the create-path sibling of the list and revoke issues already fixed in the `#736` / `GHSA-78cx-cfhm-rgmx` family, missed at the time. The created token is now owned by the authenticated caller, minting the admin role requires the caller to already hold admin authority, and a namespace-scoped caller is refused before anything is minted.
- **A namespace-scoped admin identity can no longer mint an unrestricted token (GHSA-3j8r-8wjq-9xqw)** — the admin control-plane mint (`POST /api/v1/admin/tokens`) minted an always-unrestricted token without consulting the caller's namespace authority, so an identity holding the admin role but a restricted namespace scope (for example an OIDC `role_rule` that grants `admin` together with a `namespace_scope`) could mint a token that writes outside its own scope, escalating past the boundary enforced on its own direct writes. A namespace-scoped caller is now refused fail-closed before the token is minted; an unrestricted admin is unaffected.
- **Raw downloads are served inert, and the edge rate limiters key untrusted peers by address (GHSA-3j8r-8wjq-9xqw)** — a file uploaded to the raw registry was served under its own content-type, so an uploaded HTML or SVG rendered as a page at NORA's own origin with any inline script running in the viewer's session; raw GET and ranged GET now carry `Content-Disposition: attachment` and a per-response `Content-Security-Policy: sandbox`, so the browser saves rather than renders, and the global CSP layer became `if_not_present` so the stricter per-response policy survives while the UI's own policy is unchanged. Separately, the upload and general rate limiters resolved the client key from `X-Forwarded-For` supplied by any peer, so a client at an untrusted peer could mint a fresh limiter bucket per request by varying the header; untrusted peers are now keyed by their TCP address and `X-Forwarded-For` is honoured only from configured trusted proxies, the model the auth limiter already used (`#541`).

## [1.3.5] - 2026-10-13

### Added
- **Scope eligible retention versions with include_tags (#1080)** — optional glob patterns restrict cleanup to matching version/tag names. Nonmatching and explicitly excluded names are preserved and do not consume the keep_last budget; omitted or empty inclusion lists retain existing behavior. Contributed by @mludolph.

### Changed
- **Curation files name registries as NORA does (#1092)** — a blocklist rule or an allowlist entry may name its registry in any case or by an alias NORA takes elsewhere (`PyPI`, `maven2`, `rubygems`); such entries used to match nothing. A registry name NORA does not know now fails the load, and so does an allowlist entry for every registry (`*`). In enforce mode a curation file NORA cannot load stops it with exit code 78, the configuration error the packaged systemd units do not restart into — it used to end in a panic, which they restarted every 5 seconds — and a reload keeps the previous rules; in audit mode the file is logged and skipped. Before upgrading a node that runs curation in enforce mode, check its curation files for registry names NORA does not know; rules that named a registry in another case or by an alias start to apply after the upgrade.

### Fixed
- **A configured rate limit is applied exactly (#1082)** — the `[rate_limit]` `*_rps` settings were converted to whole milliseconds per request, so any rate above 1000/s was applied as 1000/s and rates between 500 and 1000/s were rounded up (600 → 1000). The interval is now exact for every rate, and the defaults are unchanged. An instance configured with a rate between 500 and 1000/s now enforces it as written.
- **The npm package page lists every stored tarball (#1083)** — the page built its version list from the cached packument only, so a package whose tarballs were cached without one (a lockfile install, or the default settings) showed no versions, and a newer tarball the packument did not name was hidden. Stored tarballs the packument does not name are now listed as cached versions.
- **CPAN counts and lists distributions (#1084)** — the CPAN index counted every file under `cpan/authors/id/` (archives, their `.meta`/`.readme` and `CHECKSUMS`) grouped by shard letter, so two distributions showed as 7 on the dashboard and 1 in `/api/ui/stats` and `nora_artifacts_total`. It now counts distribution archives, one package per author's distribution (`A/AU/AUTHOR/Dist-Name`), and the CPAN list returns those names.
- **Crates with capitals in their name download through the cargo proxy (#1085)** — the download URL sent upstream lowercased the crate name, and static.crates.io refuses that path for a crate published with capitals (`Inflector`), so the client got 404. The upstream URL now keeps the published name; the cache key stays lowercase.
- **A pull of a locally pushed Docker image counts against that image (#1086)** — with an upstream configured, pulls of a pushed image were recorded under the upstream's namespace: the image's own metadata stayed at 0 pulls, and a stray namespaced metadata file hid its push date from curation's release-age check. Pull statistics now go beside the copy that was served. Stray `docker/<namespace>/<image>/manifests/*.meta.json` files left by earlier releases for pushed images can be deleted.
- **pub packages with capitals in their name are served (#1092)** — NORA answered 400 to a pub package name with a capital letter, while pub.dev holds a few such packages (`Pong`, `RAL`, `Flutter_Nectar`) and `dart pub get` asks for them as written. Names now follow pub.dev's own rule, `[a-zA-Z_][a-zA-Z0-9_]*`.

### Security
- **Curation and internal namespaces decide on the artifact a request resolves to (GHSA-j734-gqxg-24r5)** — a request could name an artifact otherwise than curation checked it. A path with an empty segment (`//`, a leading or trailing `/`) reached the same stored object as the path without it, past curation, internal namespaces and integrity pins; storage keys and package names now refuse empty segments, and `*` in a pattern or an OIDC scope no longer matches an empty one. Names and versions are compared in the form each registry resolves them — PEP 503 names and PEP 440 versions for PyPI, lowercase ids and normalized versions for NuGet, crates.io canonical names for Cargo, lowercase names for Terraform, `semver.clean` versions for npm, canonical versions for Go, pub_semver's form for pub — and a pattern's body takes that form in every pattern syntax, so a rule, an allowlist entry or an internal namespace holds however it spells the package or the version. File names are read as their clients read them: PyPI files as pip and setuptools do, CPAN archives as CPAN::DistnameInfo does (any extension case, `.tar.Z` included), and a RubyGems file every way RubyGems can build it, curation weighing each reading for the gem and its gemspec alike until the compact index tells which gem the file is. A Maven metadata path counts for every artifact it can belong to. Terraform module downloads and archives, a provider's files (archive, checksums, signature) and its platforms in the network mirror pass curation and namespace isolation, and an internal provider or module is answered from the cache only. For an internal name no request goes upstream, release-date lookups included.

## [1.3.4] - 2026-10-12

### Added
- **Unknown config keys are reported (#1061)** — a typo such as `[curation] mdoe = "enforce"` used to be ignored without a word. NORA now logs every unknown key with its full path at start and on SIGHUP reload, including inside proxy entries, and `NORA_CONFIG_STRICT=true` refuses them (exit 78; a reload keeps the running configuration).
- **npm: several upstreams routed by scope (#1062)** — `npm.proxies` sends each listed scope only to its own upstream, with its own Basic or Bearer credential (`auth_bearer_env`), and everything else to the default one; a private scope never reaches the public registry, not in metadata, tarballs, revalidation or audit requests. Cached objects record which upstream delivered them, and an owned scope is never served from a copy another upstream delivered. Rolling back to 1.3.3 or earlier with `npm.proxies` still in the config sends the private scopes to the default upstream, because those releases ignore the key: remove `npm.proxies` and set `NORA_CURATION_INTERNAL_NS=@scope/*` for each private scope first, so the older release never asks an upstream for those names (they are then served only from what is already stored).

### Changed
- **Library API: `nora_registry::validation::ValidationError` is `#[non_exhaustive]` and gains `ReservedPath` (#1060)** — a storage key whose first segment is `.nora-staging` is refused with the new variant. Code that matches the enum exhaustively needs a wildcard arm once; later variants will not break it again. The registry binary is unaffected.
- **npm: an unreachable upstream answers 502, and an audit NORA cannot check is refused (#1062)** — a cold miss on a dead upstream answered 404, which clients report as a missing package; it is now 502. With owned scopes or an internal namespace, an audit body NORA cannot strip of those names gets a 4xx with the reason instead of being forwarded, gzip bulk bodies are decoded and checked, and pnpm's `/-/npm/v1/security/audits` is answered. Without any upstream configured, an audit still answers `200 {}`, which clients show as "0 vulnerabilities": a registry that only hosts packages has no advisories to check them against.
- **A failed upstream is answered 502, not 404, in Maven, Docker, Cargo, PyPI and Terraform (#1073)** — when an artifact was not cached and every upstream failed (5xx, refused, timed out), these formats answered 404, which clients take as "does not exist": Maven records it in the local repository and keeps failing after the upstream is back until the update interval passes or `-U` is used. They now answer 502, as npm, Go, RubyGems, Conan, Ansible, CPAN and pub already did; a 404 still means an upstream answered that the artifact is not there (with several upstreams, one such answer is enough). NuGet, Debian and RPM keep 404, because their clients retry a 5xx several times per package. An installation that is offline on purpose should turn its default upstreams off, so that a miss stays a 404: `proxies = []` for Maven, `upstreams = []` for Docker, and `NORA_CARGO_PROXY`, `NORA_PYPI_PROXY` and `NORA_TF_PROXY` set to an empty value (in the config file a missing `proxy` means the public default).

### Fixed
- **A dead upstream no longer opens the circuit breaker of a healthy one (#1059)** — PyPI shared one breaker across all its indexes, so a dead secondary index cut off `pypi.org` too; PyPI and Docker now keep one breaker per configured upstream (`nora_circuit_breaker_*{registry="<format>:<url>"}`; the Grafana panel and `MONITORING.md` follow), `overrides.docker` is applied instead of ignored, and every exit of an upstream fetch returns the half-open probe — a revalidation whose body broke off, and five Docker exits, left the breaker answering 503 until stall recovery.
- **No temp files left behind by a shutdown or a crash (#1060)** — a SIGTERM during cache fills left `<key>.tmp.<pid>.<seq>` files beside keys for good, and a write could truncate a stored key that happened to have its temp name. Temp files are now owned by a guard and created exclusively; local writes are staged in `<root>/.nora-staging/<instance>/`, which the next start removes for instances that are gone (a second instance on the same volume keeps its own); and streamed `raw` uploads cut off by a crash are swept from `tmp/raw-uploads` after 4 hours idle.
- **A local-storage listing no longer reads the whole store (#1070)** — listing a prefix on the local backend walked every directory under the storage root and filtered the keys afterwards, so its cost grew with the size of the store: on a store of 100,000 files an npm packument cache miss took about 240 ms, and a path the upstream answers 404 (a miss on every request) timed out under 32 concurrent clients. The walk now starts at the directory the prefix names and returns the same keys as before for everything NORA stores.
- **A local-storage path that is a directory is no longer served as a file (#1072)** — on the local backend a key whose path is a directory (`raw/dir` while `raw/dir/f.txt` is stored, or a directory left empty by deletes) was opened as a file: `HEAD` answered 200 with the directory's size, `GET` broke off after the headers, `DELETE` answered 500; a path below a stored file answered 500 too. Such keys now answer as missing ones, as on S3. A raw `PUT` the local store cannot hold because the name is taken answers 409 instead of 500.
- **A download refused by curation is recorded in the audit log (#1074)** — a blocklist hit, an allowlist miss, namespace isolation or a failed integrity check answered 403 and counted in `nora_curation_decisions_total`, but left no trace in `audit.jsonl`. Each refusal now leaves one `curation_block` entry naming the caller, `package@version`, the registry and `rule: reason`.

### Security
- **The curation allowlist checks GitLab-style scoped npm tarballs (#1058)** — a scoped tarball named in full (`@vendor/a/-/@vendor/a-1.0.0.tgz`, as GitLab's npm registry serves it) yielded no version, and the allowlist lets a request without a version through as a metadata request, so an unlisted version of a package proxied from such a registry was served. Both filename forms are now read, and an unlisted version is blocked.
- **No upstream URL credentials in logs, metric labels or 503 bodies (#1059)** — an upstream configured as `https://user:pass@host` had its password logged at DEBUG, INFO and ERROR, and Docker's put it in a metric label and in the 503 body. Breaker keys drop the userinfo, and every log layer (stdout and `NORA_LOG_FILE`) masks it as `***@`.
- **The curation allowlist checks npm tarballs under a version directory (#1066)** — Font Awesome's npm registry serves `<name>/-/<version>/<name>-<version>.tgz`. That form yielded no version, and the allowlist lets a request without a version through as a metadata request, so an unlisted version of a package proxied from such a registry was served. The form is now read when the directory names the file's version, and an unlisted version is blocked.
- **The curation allowlist refuses downloads whose version NORA cannot read (#1067)** — the allowlist let a request without a version through as a metadata request, and a download whose file name NORA could not parse arrived without one. So an unlisted version was served whenever its name took an unfamiliar form (npm, PyPI, CPAN). Under an allowlist in enforce mode such a download now gets 403, with a reason naming the package; audit mode logs it. Metadata, indexes and raw files are unaffected.
- **npm tarballs from GitHub Packages are checked and cached as tarballs (#1069)** — GitHub Packages serves tarballs at `download/<@scope/name>/<version>/<sha1>`, a path without `/-/`, so NORA took it for a packument: curation did not run (an unlisted version was served under an allowlist), and the tarball was cached as metadata. Such a path is now that version's tarball: curation sees its version, and it is stored and served like any other tarball. Old entries under `npm/download/` are no longer used and can be deleted.

## [1.3.3] - 2026-10-04

### Changed
- **One upstream fetch per Docker layer, however many clients ask for it (#1003)** — a cold blob was fetched from upstream once per request: every concurrent pull, every client retry and every other node asking while the first fetch was still running opened its own upstream download and spooled its own copy, so a CI fleet or a node pool rolling one image multiplied upstream traffic by the number of clients (one 1.27 GB layer was fetched 56 times in four days). Now the first request leads the fill and every request for the same blob that arrives before it is stored joins it, streaming the same spool as it grows — including a `Range` resume, answered `206` from the shared fill. A joiner still passes its own authentication, curation, internal-namespace and quarantine checks before it joins, and only joins a fill from the upstream its own request resolved to. A fill that fails, is poisoned or panics releases the blob at once: clients already following it see the body abort (never a truncated success), and the next request starts a fresh fetch. The existing single-flight for npm metadata is unchanged; `nora_proxy_coalesced_total{registry="docker"}` counts the joins.
- **Package file modes no longer depend on the machine that built them (#1031)** — `dist/nora.nfpm.yaml` left the unit file, the shipped `nora.env` and the copyright at whatever mode the build tree had, so a builder with `umask 002` published them group-writable (0664). The modes are now explicit: 0644 for the unit and the copyright, and **0640 root:nora** for `/etc/nora/nora.env`, which holds tokens and S3 credentials and is read by systemd as an `EnvironmentFile` before the service drops to the `nora` user — it never needed to be world-readable. The packages are also installed and upgraded in CI now, in a container with systemd as PID 1, which is how the mode drift was noticed in the first place.
- **A `raw` upload answers `200`, not `201` (#1039)** — a `PUT` that created a new object answered `201 Created`, and object-storage clients read anything but `200` as a failure: `lake cache put` aborts with `error: failed to upload artifact, error 201` even though NORA has stored the object, which is the worst shape of a failure. `raw` is the surface such clients reach for — S3's own `PutObject` answers `200` — so every successful `PUT` (a create, an `If-Match` overwrite, or a re-`PUT` of identical bytes) now answers `200` and the OpenAPI document lists one success code instead of two. A client that treats any `2xx` as success sees no difference; one that asserted exactly `201` has to accept `200`.

### Fixed
- **A large Docker layer pulls through a slow or flaky upstream link (#1015)** — `proxy_timeout` was applied as a total deadline on the upstream blob request, so any layer that took longer than `proxy_timeout` to transfer was cut mid-body even while bytes kept flowing (a 3.5 GB layer with `proxy_timeout = 120` failed every attempt), and a body that broke off was discarded and fetched again from byte zero. `proxy_timeout` now bounds only the wait for upstream response headers; the body is paced by the per-chunk `read_timeout`. A body that breaks off (connection reset, stalled chunk, short body) is resumed from upstream with `Range: bytes=<written>-` into the same spool and the same digest check, up to five attempts in a row without progress; an upstream that ignores `Range` and resends the whole blob has the bytes already on disk skipped. A client `Range` on a cache miss — how containerd and dockerd resume a broken pull — is now answered `206` from the spool (or `416` past the end) instead of `200` from byte zero, which made the client read and discard everything up to its offset (`failed to discard to offset`). An upstream that refuses a resume (4xx, or a token it no longer accepts) is recorded as alive, not failed, by the circuit breaker, as on the initial request.
- **Graceful shutdown drains for a bounded time (#1016)** — on SIGTERM/SIGINT NORA stopped accepting connections and then waited for every open one with no limit, so a client that stopped reading a response (dockerd after a failed layer, a stalled proxy) held the process until the orchestrator killed it, and the steps after serving — the audit log drain and the token `last_used` flush — never ran. In-flight requests now get `server.shutdown_timeout` seconds (`NORA_SHUTDOWN_TIMEOUT`, default 15, which leaves room for the scheduler wait inside Kubernetes' default 30 s grace period); connections still open then are closed and shutdown continues.
- **Concurrent cross-device writes of one blob no longer collide (#1019)** — when a proxied blob's spool and local storage sit on different filesystems, `put_from_path` copies through a temp file, and that temp file was always `<blob>.tmp`. Two writes of the same blob at once (two clients pulling one cold layer) truncated each other's copy, a reader could briefly open the blob shorter than its content, and the second write failed with `NotFound` because its temp file had been renamed away. Each write now stages its own copy under a unique name, the same way `put()` already did, so every concurrent write succeeds and only a complete file is ever published.
- **The systemd unit ships under `/usr/lib`, not the aliased `/lib` (#1023)** — Debian policy has forbidden `/lib/systemd/system` since the `/usr` merge, and that is where the packaged unit went: four `aliased-location` lintian errors in every release, and an install path that is a symlink into `/usr` on any current system. Both the `.deb` and the `.rpm` now place it at `/usr/lib/systemd/system/nora.service`, where systemd looks for it, and `dpkg -L` lists only that path. Fixed by @nicholas-rees.
- **A fresh package install starts instead of crash-looping (#1025)** — the `.deb`/`.rpm` and `install.sh` defaults set `NORA_HOST=0.0.0.0` with no `NORA_PUBLIC_URL`, which validation rejects, so the service panicked (SIGABRT) and systemd restarted it every 5 s forever. The shipped defaults are now `NORA_HOST=::` (IPv4 and IPv6, falling back to IPv4 where IPv6 is unavailable) with `NORA_PUBLIC_URL=http://localhost:4000`, the same as the Docker image; set your real address for clients on other hosts. A configuration NORA cannot start with now exits with status 78 (EX_CONFIG) and a clear message instead of panicking, and the unit files carry `RestartPreventExitStatus=78`, so an existing install whose `nora.env` still has the old defaults stops once with the reason in the journal rather than looping.
- **An upgrade stopped the registry and never started it again (#1035)** — `apt upgrade nora` and `dnf upgrade nora` reported success while leaving the service down until somebody ran `systemctl start nora`. Both maintainer scripts ignored the argument that separates an upgrade from a removal: `prerm` stopped the unit and dropped its enablement on every upgrade, and `postinst` re-enabled it but started nothing. An upgrade that aborted before `postinst` — a non-interactive `dpkg` stopping at an edited `nora.env` conffile prompt — left the unit both stopped and disabled, so not even a reboot brought it back, and under `unattended-upgrades` the registry went down at night with client failures as the first signal. `prerm` now stops and disables only on a real removal (dpkg's `remove`, rpm's last instance), `postinst` runs `systemctl try-restart` on an upgrade so a unit the administrator had stopped stays stopped, and both tolerate a system without systemd instead of failing the install. The behaviour is covered by `scripts/test-package-scriptlets.sh` in CI, which runs the real scripts against a stub `systemctl` and asserts which verbs they invoke.
- **`raw` rejected a retried upload of unchanged bytes (#1036)** — a `PUT` with no conditional headers to a key that already held identical content answered `409 File already exists`, the same as a genuine conflict. Object-storage clients that retry an upload after a partial transfer expect a retry of the same bytes to succeed, not fail. The unconditional `PUT` path now compares the uploaded content's sha-256 against the stored object's pin (the same lookup already used for `If-Match`) and treats a match as success instead of a conflict. Different bytes under an existing key are unaffected — immutability still holds, and still answers `409`.
- **A false `INTEGRITY VIOLATION` on the local backend (#1041)** — the body of an object and its hash pin are written as two separate steps (a `rename`, then an append to the NDJSON pin sidecar), so two writers of one key could interleave into "body from one writer, last pin from the other". The next read then failed hash-pin verification and refused to serve bytes nobody had tampered with: `INTEGRITY VIOLATION: refusing to serve tampered artifact`. It surfaced on a Docker pull-through cache, where a manifest's `.meta.json` is written both by the pull counter and by the proxy-cache fill — one key out of 4039 failed a `nora migrate`, and the same read path serves client pulls, so that manifest's metadata was unreadable until the key was rewritten. Both durable steps now happen inside a per-key critical section in the backend itself, so no writer can produce the split, whether or not it takes a publish lock. The object-store backends were never affected: there the pin travels in the object's own metadata, written in the same request as the body. A crash between the two steps still leaves a stale pin behind, which an operator repairs by rewriting the key — the body is intact.

## [1.3.2] - 2026-09-19

### Added
- **CPAN proxy registry (#1004)** — NORA can now proxy and cache CPAN indexes and distribution archives, apply curation controls, and browse cached distributions with all available versions in the web UI. Contributed by @0x62ash.

### Changed
- **`lock-audit` runs in CI (#980)** — the check guards a documented invariant (`publish_lock` serializes all writes to the same artifact path) but was referenced only from the `Makefile`, so nothing ran it and a red `make check` reached v1.3.0. It is now a step in the Coherence job, with its self-test running first: a heuristic over source text that breaks prints nothing, which is indistinguishable from a clean tree. The self-test also runs the audit under every awk on the image, so a gawk-only construct creeping back in fails the job instead of quietly disabling the check.
- **No spurious htpasswd warning in OIDC-only deployments (#996)** — `Auth enabled but htpasswd file not found or empty` was logged at `warn` even when OIDC providers are configured and are the intended (and only) write path, training operators to ignore auth warnings. With OIDC active it is now an `info` line (`Basic auth disabled (no htpasswd); OIDC is the write path`); the `warn` remains when neither htpasswd nor OIDC is configured.

### Fixed
- **Audit log records the real actor, not `api` (#985)** — every audit entry used the literal `"api"` as the actor, so a delete or overwrite made with an admin token and one made by a Basic-auth user (or anonymously) were indistinguishable in the security log. Write events (push, delete, overwrite, reindex) now record the authenticated username, or `anonymous` when the request carries no identity; background cache events (proxy fetch, cache hit, local pull) record `proxy`.
- **Docker repository page cost is bounded, not registry-wide (#986)** — opening `/ui/docker/{name}` listed every key under `docker/` to find namespaced copies of the image, so each page view grew slower as the whole registry grew (on an object store, a listing whose size tracks the total object count). It now lists only the image's own prefixes — `docker/{name}/manifests/` and, for each configured upstream, `docker/{namespace}/{name}/manifests/` — a bounded number of requests independent of how many unrelated repositories exist. Namespaced tags are still shown.
- **OpenAPI `/health` documents `registries` as an open map (#987)** — the schema described `registries` as a fixed struct with seven named fields (`docker`, `maven`, `npm`, `cargo`, `pypi`, `go`, `raw`), so clients generated from the document missed every format added since (RubyGems, Terraform, Ansible, NuGet, Pub, Conan, RPM, Debian, CPAN) and treated disabled formats as always present. It now matches the runtime `HashMap<String, String>` of enabled registries — an `additionalProperties` string map keyed by any `RegistryType::all()` name.
- **PyPI simple index reads file hashes from one listing (#991)** — `GET /simple/{name}/` read each locally stored file's `.sha256` sidecar with its own storage request, so a package with N files cost N+1 round-trips per response in both the HTML and the PEP 691 JSON form; on an object store each is a network request. Every stored file now also gets an empty marker object whose key carries its digest (`pypi-sha256/<project>/<filename>/<sha256>`), and the index reads every digest from one listing, so its cost no longer depends on the number of files. Files stored before the upgrade are served from their sidecars and get their markers in the background; a file with no marker, or with more than one, is always served from its sidecar, which is still written and stays authoritative. Retention removes a file's markers together with the file.
- **Image tags move only after the builds, packages and provenance have succeeded (#992)** — the release workflow pushed the RED OS and Astra images under their version and `latest-*` tags in its first job, before the arm64 image, the deb/rpm packages and SLSA provenance were built, and the alpine tags moved before the packages and provenance existed; when a later job failed, public channels pointed at a version with no GitHub Release. Every image is now pushed by digest only, and a single job moves all public tags — alpine, RED OS and Astra, in GHCR and Docker Hub — once the arm64 image, packages and provenance have succeeded. Before any tag moves it starts each variant from its digest and checks `/health`; after promotion it checks that every promoted tag resolves to the expected digest in both registries and starts the promoted multi-arch alpine tag. Re-running the job promotes the same digests. The GitHub Release is still created after promotion, so if that last job fails the tags stay public until it is re-run. RED OS and Astra images are now signed with cosign, and the post-release gate verifies their signatures.
- **OIDC token rejections are logged and counted (#994)** — a rejected OIDC token returned a generic `401` while the reason (a lifetime ceiling, a wrong `aud`, a bad signature, a missing role rule) was discarded, so operators could not tell the cases apart. The auth middleware now emits a `warn` event carrying the full reason (never the token) and increments `nora_auth_oidc_rejected_total{reason}` with a bounded reason set (`disabled`, `no_provider`, `lifetime_exceeded`, `no_role_rule`, `algorithm`, `jwt_invalid`, `jwks`, `other`).
- **Serve Android APKs with their package MIME type (#997)** — raw `.apk` downloads now use `application/vnd.android.package-archive`, allowing Android browsers to hand them directly to the package installer.
- **A proxied Docker blob streams while it is still being fetched (#1001)** — a cache miss used to download the whole blob to a temp file, store it, and only then start the response, so a client saw nothing, not even the status line, until the blob was fully cached. containerd 2.3 caps that wait at a hard-coded 30 s (`ResponseHeaderTimeout`, not configurable from `hosts.toml`), retries once and gives up, and each abandoned request deleted the partial spool; on a slow upstream link every layer over a few hundred MB was re-fetched from scratch on every attempt and never cached — one 1.27 GB layer was started 56 times in four days without completing once. The response now goes out as soon as upstream has answered, the body follows the spool file as it grows, and the fill runs detached from the request, so a client that gives up mid-fill still leaves a cached blob behind for its retry. The digest is still verified before the blob is stored, and the last byte of the response is withheld until that verdict is in, so a poisoned upstream can never complete a `Content-Length` body; a mismatch, which was a `502` sent before any bytes, is now an aborted body on a `200`, the same failure mode the cached serve path already has. A proxied digest enters quarantine only once its fetch has verified, so a failed or poisoned fetch no longer starts the cooldown clock for the real blob.

## [1.3.1] - 2026-09-09

### Changed
- **npm rebuilds a packument concurrently (#956 follow-up)** — `regenerate_packument` walked `versions/` and `dist-tags/` one key at a time. On an object store each key is a round-trip, and #956 put that walk on a read path, so the first request after a packument went missing paid one round-trip per version: 505 reads and 0.77 s for a 500-version package against a loopback S3 store, linear from there. It now reads them through the same buffered fan-out the RPM and Deb index rebuilds use, keeping the lenient behaviour — an unreadable or unparsable version is skipped rather than failing the rebuild.
- **Every storage round-trip is counted (#969 follow-up)** — `stat`, `pin`, `list` and `list_with_meta` reached the backend without touching `nora_storage_operations_total`, which is why a handler issuing one `stat()` per file (tens of thousands of HEAD requests on a single PyPI index response) moved no metric and could only be found by reading code. All four now increment it; on `stat`/`pin` an absent object or an unpinned one is `status="miss"`, so ordinary misses do not inflate error-rate alerting. Counters only — no behavioural change.
- **Changelog entries live in `changelog.d/` (#971 follow-up)** — `## [Unreleased]` in `CHANGELOG.md` is no longer edited by hand. Each change adds `changelog.d/<number>.<category>.md`, and `scripts/changelog-fragments.sh` assembles them (`--check`, `--render`, `--apply`, `--release <version>`). Three pull requests merged into 1.3.1 each added a bullet to the same few lines and each conflicted with the previous one; separate files cannot. A `.gitattributes` union merge was the lighter alternative and was rejected: it duplicates the `### Fixed` heading when two branches both introduce it, and it is unclear whether the merge performed on the forge honours the driver at all, which is where the conflicts actually surfaced.

### Fixed
- **PyPI simple JSON no longer stats every file (#969)** — the PEP 700 fields added in 1.3.0 made `GET /simple/{name}/` with a JSON `Accept` header issue one storage `stat()` per file in the index, serially. On an object store that is a HEAD round-trip each, so the response time scaled with the number of files the index lists and uv — which always negotiates the JSON index — hit its timeout; the HTML index pip uses was never on that path. Each file’s `size` now comes from the listing the handler already performs, and the cached `dates.json` is read once per response instead of twice. Measured on S3 against a 40 000-file proxied index: `uv lock` went from 129.8 s and 59 764 storage HEAD requests, failing after three retries, to 0.5 s and 2. A second regression on the same path is fixed with it: an upstream that answers the PEP 691 JSON without `upload-time` left nothing cached, so every request re-downloaded the whole upstream index; it is now recorded once, while a failed fetch still caches nothing so a transient outage stays retryable.
- **`lock-audit` no longer depends on gawk (#971 follow-up)** — Checks 1 and 3 used gawk's three-argument `match()`, which mawk rejects. mawk is the default `awk` on Debian, Ubuntu and the CI images, and an aborted awk prints nothing — so on any machine without gawk the audit reported no findings and looked clean. The awk programs are now POSIX, and `scripts/test-lock-audit.sh` runs the audit under every implementation it finds, asserting they agree *and* that each run still produced the known finding, so "both silent because both aborted" cannot pass.
- **`lock-audit` no longer reports a guard that cannot drop early (#971)** — Check 2 scanned forward from the end of a guarded block to the next column-0 `}` and flagged the first storage write it met, with no notion of branch exclusivity. A `publish_lock` taken under `if !is_tarball` was therefore reported against a write under `if is_tarball`, which no request can reach on the same path. The scan now skips a write whose enclosing `if` chain contains the textual negation of a condition enclosing the guard. Where the reasoning is beyond textual analysis, a `// LOCK-SAFE: <reason>` comment inside the block of the write exempts it, with the reason recorded next to the code; a bare marker with no reason silences nothing, and the function-level markers the repo already carries are deliberately not honoured, because a function-wide exemption would hide a genuine finding elsewhere in the same handler. `scripts/test-lock-audit.sh` pins all four directions.
- **npm no longer caches a proxied packument over a locally owned key (#975)** — `npm/{name}/metadata.json` is the assembled form of keys this registry owns, but the proxy branch cached the upstream document there unconditionally. On the metadata path that branch is reached with local versions present only by falling through the rebuild — its write failed, or the read-back missed — and the cached upstream document then dropped every locally published version from the packument. It did not self-heal, because the read-path rebuild triggers on the key being absent and it now existed with the wrong content, so `npm install pkg@<locally-published-version>` failed until the next publish. The write also landed unserialized against the `publish_lock` released a few lines above, so a concurrent publish could be overwritten. The upstream bytes are still served for that request; only the write is skipped, and the next request retries the rebuild.

## [1.3.0] - 2026-09-06

### Added
- **PyPI Simple JSON carries PEP 700 fields (#896)** — the PEP 691 JSON response (`application/vnd.pypi.simple.v1+json`) now also emits `meta.api-version: "1.1"`, a project-level `versions[]` list, and per-file `upload-time` (RFC 3339) and `size` (bytes), so tools like Renovate can compute a minimum release age without fetching every file. `size` is emitted for locally stored artifacts and `upload-time` from the cached upstream dates on the proxy path — each is included where known.
- **Hash pins on S3/GCS via object metadata** — the SHA-256 integrity pin is no longer a local-filesystem-only feature. On object-store backends it is written as the user-defined `sha256` object metadata, atomically with the object, and read back on GET/HEAD, so buffered reads verify at rest and raw files get `ETag`, `If-None-Match` (304) and `If-Match` conditional overwrite on every backend. Pins are now a backend concern: the local backend keeps its NDJSON sidecar (same path and format, no migration), the object-store backend keeps object metadata, and the storage wrapper only validates keys and runs the fail-closed verify gate. Objects written before the upgrade carry no metadata and stay open-world until they are rewritten; `nora re-pin` rewrites the object on an object store, since object metadata cannot be changed in place.
- **Raw upload integrity via `Repr-Digest` (RFC 9530)** — a raw `PUT` may declare `Repr-Digest: sha-256=:BASE64:`; NORA verifies the received body against it before committing, so a corrupted or truncated upload is rejected with `400` instead of being pinned. The pin itself is always the server-computed hash; the header only gates the commit. A `Repr-Digest` without a sha-256 entry is rejected rather than silently skipped.
- **npm serves the abbreviated packument to installers** — `npm install` asks for `application/vnd.npm.install-v1+json`, and NORA ignored it and returned the full document to every client. The packument path now projects to npm's abbreviated shape, keeping the per-version fields an installer actually resolves on (`dependencies`, `os`, `cpu`, `engines`, `peerDependenciesMeta`, `dist`, `deprecated`) and dropping readme, maintainers, repository, per-version `description`, `scripts` and `gitHead`. Measured against a live upstream with every version preserved: lodash 247 652 → 71 989 B (−70.9%), express 804 975 → 344 703 B (−57.2%). The short form is derived locally rather than requested upstream, so exactly one canonical object stays cached per package and a short document can never displace the full one; `Vary: Accept` goes with it, because metadata is `Cache-Control: public` and the body now varies by a request header. An unparsable body is served unchanged rather than turned into an error (#957).

### Changed
- **Compile-time integrity witness on the streaming serve path (#849)** — the streaming artifact serve now routes through a sealed sole-sink whose only constructor takes an EOF-verifying stream, so handing a raw reader to the response body on an integrity path is a compile error — the type-level match of the buffered `verified_body` sink. A blob tampered on disk aborts the body mid-stream (the client gets a broken transfer, never the tampered bytes under a clean `200`) instead of streaming out unverified; explicit partial-content range serves take a separate open-world sink.
- **Registry dispatch is keyed on the `RegistryType` enum (#369)** — dispatch across config, retention, metrics and the UI is now an exhaustive `match RegistryType` generated from one list, instead of scattered string comparisons. Adding a format is a single line and can no longer silently miss a call site (it becomes a compile error). No behavioral change.
- **Blocklist rules with a literal name are looked up by name (#953)** — `BlocklistFilter::evaluate` ran three glob matches per rule on every artifact download, which is free for a hand-written file of a few dozen rules and not free once the file is generated. A rule whose `name` is a literal now sits in a hash map and a rule whose name is a pattern stays in a scan; the winner is still the first matching rule in file order, so the `reason` a client reads in the 403 does not change.

### Security
- **The repository signing key is never enumerated by storage `list()` (#891)** — the OpenPGP signing key at `<storage.path>/.signing/nora.key` (persisted owner-only, `0600`) was swept into every enumeration-based operation because `list()`/`list_with_meta()` excluded only the pin sidecar: `backup` wrote it into the tar at `0644`, `migrate --to s3` copied it into the bucket as a plaintext object, and GC/retention and the browse UI treated it as an artifact. Both backends now exclude the `.signing/` prefix from enumeration, so the key can neither be exfiltrated (tar / object) nor deleted; it is loaded via direct filesystem I/O and never through `list()`, so there is no runtime impact. Provision the key out-of-band.

### Fixed
- **npm rebuilds a missing packument instead of answering 404** — a hosted package whose derived `metadata.json` was absent returned `404` while every published version was still sitting in storage. The reassembly already existed (`regenerate_packument`, which lists `versions/`, `dist-tags/` and `pkg.json`) but only the publish path reached it, so a read fell through to the upstream proxy and 404'd for a package that exists only in this registry. The read path now rebuilds when `versions/` is non-empty, serves the result and re-materializes the packument so the cost is paid once — under the same `publish_lock` as publish, so a fleet stampeding one package rebuilds it once rather than once per request, and before the namespace guard, because serving locally-owned bytes is always allowed while that guard exists to stop the upstream fetch. A name with nothing behind it still returns 404. New `nora_packument_rebuilt_total{registry}`: a non-zero rate means storage was written or restored outside NORA (#956).
- **Docker GC keeps the digest alias of a tagged manifest (#949)** — since tag-rooted GC shipped in 1.2.2, a GC run deleted `manifests/sha256:<digest>.json` while `manifests/<tag>.json` with the same bytes survived, so pulling a tagged image by digest returned 404 afterwards. The mark phase now roots each tag manifest's digest alias, and an orphaned digest manifest takes its `.meta.json` sidecar with it instead of leaking it forever.
- **Retention rebuilds the npm packument after deleting versions (#961)** — npm retention deleted a version's tarball and `.sha256` sidecar and nothing else, so the per-version document and the packument entry survived and the registry kept advertising versions it could no longer deliver. The version's key set now includes `npm/<pkg>/versions/<v>.json`, and the packument is regenerated afterwards under the same publish lock, the way retention already rebuilds RPM and Debian indexes.

## [1.2.2] - 2026-08-30

### Added
- **Size-based eviction for proxy-cached RPM and Debian files (#866)** — `[gc] proxy_cache_max_bytes` (`NORA_GC_PROXY_CACHE_MAX_BYTES`, default `0` = off) makes GC evict the oldest proxy-cached files by mtime until the cache is within the budget. Hosted packages and repository index files (`repodata/`, `Packages`, `Release`) are never evicted. New metrics `nora_gc_proxy_cache_evicted_total` and `nora_gc_proxy_cache_bytes_freed_total`; `nora gc` prints an eviction summary.

### Changed
- **Docker GC is rooted at tags (#655)** — GC built the referenced-blob set from every stored manifest, so a re-pushed tag left its previous digest manifest behind, and that manifest kept its layers referenced forever. The set is now built from tag manifests only, so digest manifests that no tag reaches, and the layers only they hold, are reclaimed.
- **Maven proxy metadata is not rewritten when nothing changed (#888)** — under a low or zero `metadata_ttl`, every metadata request wrote the merged `maven-metadata.xml` and its four checksums back to storage even when the merged document was byte-identical to the cached one. Those five writes are now skipped when nothing changed.

### Security
- **Anonymous dashboard callers no longer see proxy upstreams (#934)** — with `anonymous_read = true` the dashboard API listed every mount point's upstream registries to unauthenticated callers, disclosing the proxy topology. Unauthenticated responses now carry an empty `proxy_upstreams`, and credentials sent to a publicly browsable page are validated so authenticated users still see them.

### Fixed
- **Docker retention counts only tags toward `keep_last` (#932)** — every push stores a manifest under both its tag and its digest, and retention counted both, so `keep_last = 3` on four tags kept two. Digest references are now skipped by retention and filtered out of the tag list API.
- **PyPI follows relative links in upstream mirror indexes (#877)** — mirrors that return relative `href`s in the simple index (for example `../../packages/torch-2.4.0.whl`) failed because the raw relative path was rejected as an invalid URL. Links are now resolved against the index page URL.

## [1.2.1] - 2026-08-29

### Fixed
- **Retention `exclude_tags` no longer uses up the `keep_last` budget (#926)** — excluded versions took positions in the sorted version list without being counted as kept, so when they sat at the top, versions below them were pushed past the `keep_last` threshold and deleted. Only non-excluded versions now count toward `keep_last`.
- **GC no longer prunes npm metadata in proxy mode (#925)** — tarballs of a proxied package are cached on demand, so a missing local tarball is expected, but GC treated it as an orphan and removed the version from the cached metadata. The npm phantom cleanup is skipped when npm runs as a proxy.
- **npm revalidation no longer loops on a missing cached body (#867)** — a `304 Not Modified` whose cached body was gone returned nothing but left the `.meta` validators in place, so every TTL cycle sent the same validators, got another 304 and never recovered. The stale validators are now deleted so the next request fetches the document again.

## [1.2.0] - 2026-08-23

### Added
- **Docker cross-repo blob mount (`?mount=&from=`)** — `POST /v2/{name}/blobs/uploads/?mount={digest}&from={repo}` copies a blob from another repository on the same registry instead of re-uploading it. Returns `201 Created` with `Location` on success, falls back to a regular upload session if the source blob is missing (#917).
- **Resumable downloads (`Range` / `206 Partial Content`) for every format** — what Docker blob GET gained in #657 now covers all artifact payloads: maven release artifacts, npm tarballs, pypi files, gems, cargo `.crate`s, go module zips, nuget `.nupkg`s, terraform provider/module archives, conan blobs, deb/rpm packages, ansible collections, pub archives, and raw files. A single-range request is served straight from the storage backend's native ranged read (local file seek, S3/GCS ranged GET) via a shared helper, so an interrupted `curl -C -`/pip/apt download resumes instead of restarting; a resume at end-of-file gets the RFC 9110 `416` + `Content-Range: bytes */{size}` that tells the client it already has everything (previously Docker re-served the full blob), and a failed ranged read falls back to the full 200 instead of a 500. Full-200 artifact responses advertise `Accept-Ranges: bytes`. Mutable content (maven-metadata.xml, packuments, indexes, `dists/`, `repodata/`) neither advertises nor honors ranges — a resumed range across a rewrite would splice two generations. For the same reason `raw`, the one overwritable format, honors `If-Range` against its pin ETag. A partial body cannot be re-hashed, so a ranged serve carries no server-side integrity check (the #657 precedent — the client's own lockfile/checksum covers it), and on formats where the digest-quarantine gate needs the whole object a range request under an active quarantine policy falls back to the gated full response rather than bypassing it (#893).
- **CI builds a per-PR test image** — every non-fork PR now pushes `ghcr.io/getnora-io/nora:pr-<number>` (alpine, amd64) after the `test` job passes, and auto-comments the `docker pull` / `docker run` command on the PR so reviewers can test without building locally. Fork PRs are skipped (no `packages:write` token) (#908).
- **Per-PR test images are now garbage-collected** — a `pr-image-cleanup` workflow deletes `pr-<number>` from GHCR when its PR closes, plus a daily sweep removes any `pr-*` orphan older than 7 days (GHCR has no native tag TTL) (#910).

### Fixed
- **Maven keeps server-generated artifact metadata authoritative** — a Maven client that re-uploads a stale artifact-level `maven-metadata.xml` after a concurrent deploy no longer overwrites the version list NORA generates: an uploaded artifact-level metadata document (and its checksums) is recognized by its shape and dropped, while version-level (SNAPSHOT) and group-level (plugin) metadata are still stored verbatim. On a proxy refresh, locally hosted versions are merged into the refreshed upstream document instead of being replaced by it, and the `.md5`/`.sha1`/`.sha256`/`.sha512` sidecars are recomputed from the merged document. The proxy-side merge runs under the same `publish_lock` as the upload-side regeneration, so the document and its checksums are written as one critical section and stay mutually consistent under concurrent fetch and publish (#887).
- **Docker returns OCI-conformant 429 for concurrent-upload limit** — `POST /v2/{name}/blobs/uploads/` now returns an OCI `TOOMANYREQUESTS` error body with `Retry-After` header when the concurrent-upload ceiling is reached, instead of a plain status code that some clients could not parse (#895).
- **Object-store timeouts sized for client-paced streaming** — `put` and `get` operations on the object-store backend now use timeouts proportional to the expected transfer size, so large blob uploads on slow links no longer time out spuriously (#894).
- **Cancelling a blob upload frees the session instead of leaking it** — `DELETE /v2/{name}/blobs/uploads/{uuid}`, the OCI cancel verb, was never routed: the upload dispatcher matched only `PATCH` and `PUT`, so a client that correctly cancelled got `405 Method Not Allowed` and its session stayed in the map until the 30-minute TTL, still holding one of `max_upload_sessions`. `DELETE` now removes the session and its temp file and answers `204 No Content`. Two supporting fixes: a rejected `POST` no longer leaves behind the zero-byte temp file, and the `429`'s `Retry-After` is jittered over 3–10 s (#897).
- **npm self-prime metadata on tarball download** — `ensure_npm_metadata_cached` fetches and caches the packument on a tarball cache-miss so `trust_upstream_dates` matures old npm artifacts correctly; includes `is_internal_namespace` guard (#68) (#903).
- **PyPI internal bookkeeping files excluded from simple index and downloads** — `dates.json` (used by `trust_upstream_dates` quarantine) was leaking into PEP 503/691 package listings and was directly downloadable; strict clients like `uv` require hashes on every file entry, causing parse failures. Both listing and download paths now filter via `is_valid_pypi_filename()` (#891).
- **PyPI `ensure_pypi_dates_cached` no longer leaks internal package names upstream** — the function was missing the `is_internal_namespace` guard that Cargo and npm already had, causing internal-namespace package names to be sent to external upstream registries (#68 dependency confusion surface) (#905).
- **Conan v1/ping route added** — Conan 2.x client hard-codes `GET /v1/ping` in `ClientV2Router.ping()` before any v2 API calls; the missing route returned 404, causing the client to refuse further interaction (#901).
- **Docker fails closed on transient storage errors in manifest reads** — a transient storage error during manifest GET now returns 500 instead of 404, preventing clients from interpreting a storage hiccup as a missing manifest (#911).
- **Atomic token-file writes; store errors answer 503, not 401** — token CRUD operations use atomic file writes (write-to-temp + rename), and a storage I/O error during token validation now returns `503 Service Unavailable` instead of `401 Unauthorized` which would cause clients to discard valid credentials (#912).
- **Retention and GC unified into one scheduler** — retention and GC no longer race for the cleanup lock; a single scheduler runs retention first, then GC, so retention actually executes instead of being starved by GC (#914).

### Performance
- **rpm/deb index-rebuild sidecars read concurrently** — sidecar files are read in parallel during index regeneration, reducing rebuild time on repositories with many packages (#913).

### Security
- **h2 updated 0.4.13 → 0.4.17** — addresses RUSTSEC-2026-0258 (#916).

### Docs
- **README: expanded supported registries table and fixed legend link** (#900).
- **Documented `docker_anon_pull` in env example and llms.txt** (#899).

## [1.1.0] - 2026-07-26

### Fixed
- **Ansible collections with more than 100 versions now install through the proxy** — `ansible-galaxy` pages a collection's version list at `limit=100`, and galaxy_ng returns the `links.next`/`first`/`last` pagination pointers as *host-relative* paths (`/api/v3/plugin/…/versions/?offset=100`, no scheme or host). The metadata URL rewriter only rewrote absolute upstream URLs, so those relative links passed through untouched; `ansible-galaxy` then resolved them against NORA's host root, dropping the `/ansible` mount prefix, and every request for page 2+ 404'd — surfacing as `Error when getting available collection versions for <ns>.<name> … (HTTP Code: 404)` (e.g. `community.docker`, 148 versions). The rewriter now also maps the root-relative pulp paths to root-relative NORA paths (`/api/v3/plugin/…/index/` → `/ansible/v3/collections/`, `…/artifacts/` → `/ansible/download/`), kept path-only so the client's relative-link resolution keeps the mount. Collections with ≤100 versions never paginated and were unaffected.
- **Retention and GC schedulers run once at boot** — both schedulers used to wait a full interval before their first pass, so a process restarting more often than the interval (rolling deployments, crash loops) never ran either of them, accumulating unbounded garbage while the schedule looked configured. The interval's first tick now fires immediately, and the boot pass waits on the shared cleanup lock (instead of skip-if-held) so retention and GC don't race each other out of their first run.
- **Cargo sparse index now advertises `auth-required` on private deployments** — with auth enabled and `anonymous_read` off, `/cargo/index/config.json` sets `"auth-required": true` (RFC 3139) so cargo sends credentials on index and download requests. Previously cargo only authenticated the publish API, and every sparse-index fetch against a private instance failed with 401 before publish even started.
- **Scoped npm packages round-trip on S3 / object_store backends** — `encode_object_key` percent-encodes `@`→`%40` for the storage key, but `object_store::path::Path::from` then treats that key as a to-be-encoded path and percent-encodes the `%` again to `%2540` (its `INVALID` set includes `%`, not `@`). On read-back the key never decoded, so a scoped package's `list`+`get` found nothing and `regenerate_packument` wrote an **empty** `versions` map — `npm install @scope/pkg` failed with `No matching version found` / `ENOVERSIONS` even though every version tarball was stored intact. `decode_object_key` now reverses the double-encoding (`%2540`→`@` before `%40`→`@`), and publish fails closed (500, nothing committed) if the just-published version isn't visible in the packument it regenerated. The local-filesystem backend never double-encoded and was unaffected; reproduced on MinIO, SeaweedFS, RustFS and Garage.
- **Docker serves locally-pushed manifests without upstream revalidation** — a manifest pushed to a proxy-enabled repository is now served from local storage directly, instead of being revalidated against (and shadowed by a 404 from) the upstream.
- **`registries.enable` back-propagates to the per-registry flags** — setting the consolidated `registries.enable` list now flips each named format's own `enabled` flag, so enabling rpm/deb through it no longer leaves those routes returning 404.
- **Object-store reachability cache self-expires on a stalled refresh** — the cached reachability verdict is now treated as stale past a max age even if the background refresh loop stops advancing it, so a wedged refresher can't pin health to a permanently-stale answer.
- **`/health` and `/ready` no longer probe object storage** — the liveness/readiness endpoints answer from process state instead of issuing an object-store round-trip per probe, so a slow or throttled backend can't turn a health check into a failed probe.

### Added
- **Pull-through proxy and offline mirror for rpm and deb** — the last two hosted-only formats gain the proxy mode every other format has. A repository name maps to a single upstream repo (`[rpm.proxies] fedora = "https://dl.fedoraproject.org/…/os"`, `[deb.proxies] debian = "https://deb.debian.org/debian"`, string or `{ url, auth }`; `NORA_{RPM,DEB}_PROXIES="repo=url|auth,…"`) — per-repo rather than a flat upstream list because rpm/deb have no global coordinate space, and exactly one upstream per repo because mirrors of the same distro repo lag each other and mixing them within a TTL window can serve a repomd.xml whose referenced blobs belong to a different sync generation. A proxied repo is read-only (publish/delete/reindex → 409); upstream metadata — `repodata/`, `dists/` indexes, and the upstream's own signatures and keys — is served verbatim within `metadata_ttl` seconds (default 300, non-positive revalidates every pull, `Cache-Control: no-cache` to clients), packages (`.rpm`/`.drpm`, `.deb`/`.udeb`) are cached immutably, and when the upstream is down the stale cache is served with `x-nora-stale: true`. The proxy path reuses the shared machinery: circuit breaker, upstream-hostname leak detection, cache-hit/miss metrics, and the digest quarantine (`[curation.rpm]` / `[curation.deb]` overriding the global `curation.quarantine`) gating packages — never the mutable indexes. For air-gapped clients, `nora mirror rpm --repo <name> [--arch x86_64,noarch]` and `nora mirror deb --repo <name> [--dist bookworm] [--component main] [--arch amd64]` enumerate the upstream package list *through* the proxy (repomd.xml → primary.xml; Release → Packages, `.gz`/`.xz`/plain) and pre-fetch every package, skipping what the cache already holds — after a run, dnf/apt clients work with the upstream unreachable.
- **Retention over rpm, deb, and raw** — the three formats retention previously skipped silently. rpm/deb versions are collected from the metadata sidecars (payloads never read) and grouped per `{repo}/{arch}/{package}` — structured-layout deb packages per `{repo}/{distribution}/{component}/{arch}/{package}`, so `keep_last` counts within each distribution × architecture's independent index (`all`/`noarch` packages form their own group); deleting a version removes the package and its sidecar, and every touched repo's indexes are rebuilt **and re-signed** under the publish lock afterwards — retention can no longer leave a signed index advertising deleted packages. Raw groups depth-2 path prefixes (`raw/{name}/{version}/…`) as the aging unit, so a directory of related files ages out together; root-level files are never collected. New optional `name_glob` on retention rules targets groups within a registry (e.g. `*-dev-*/*` for an age-only policy on dev repositories, `*-stream-*/*` for a keep-last window) — first matching rule wins, and no matching rule still means keep forever. `nora retention-apply --yes` signs regenerated indexes with the same key as the server.
- **Per-rule namespace scope for OIDC role rules** — an `[[auth.oidc.providers.role_rules]]` entry may set `namespace_scope = ["ci-transport/**"]` to narrow the provider's scope for identities matched by that rule. A write must satisfy **both** the provider scope and the rule scope — the provider scope stays a hard ceiling, and a rule cannot widen past it. Lets one issuer grant, e.g., pull-request CI builds write access confined to a transport prefix while main/tag builds keep the provider-wide scope. Absent = inherit the provider's `namespace_scope`; enforcement mode stays provider-level. Also corrects the config doc example for `role_rules`, which showed a map form that fails to parse (the real shape is an array of tables with `pattern`/`role`).
- **Intra-segment `*` wildcards in `namespace_scope`** — scope patterns now match a `*` within a single path segment (e.g. `team-*/ci`), not only the `**` cross-segment form, so a scope can target a naming convention inside one level without opening the whole subtree.
- **A geo/policy-blocked upstream is now observable** — when a proxied upstream answers a fetch with a 4xx carrying a policy/geo block signature (`x-amzn-waf-reason`, as an AWS CloudFront + WAF geo-block does), NORA emits a `warn` log naming the registry and reason and increments `nora_upstream_policy_blocked_total{registry,reason}`, instead of relaying an anonymous 404 indistinguishable from a genuinely absent artifact. The relayed 404 status and the circuit breaker are deliberately unchanged — a policy block is not an availability failure, so it must not trip the breaker — but it is no longer silent.

## [1.0.1] - 2026-07-13

### Security
- **The browse web UI is now gated on a private deployment.** With auth enabled and `anonymous_read` off, the UI, its JSON API (`/ui`, `/api/ui`), and the API docs (`/api-docs`) were served without authentication — enumerating every repository and package a private registry exists to hide. They now require credentials unless `anonymous_read` (which already exposes the same names through the registry read APIs) or the new `auth.public_web_ui` (`NORA_AUTH_PUBLIC_WEB_UI`, default false) opens them; an unauthenticated request gets a Basic challenge so browsers prompt. Health/readiness probes stay unconditionally public. `/metrics` gets its own `auth.public_metrics` (`NORA_AUTH_PUBLIC_METRICS`, default **true** — scrapers rarely carry credentials and labels name registry formats, not repositories); set it false to gate metrics too. **Behavior change:** operators who relied on an anonymous web UI while keeping the registry APIs authenticated must set `public_web_ui = true` (or enable `anonymous_read`).

### Added
- **Structured apt repository layout (`dists/{distribution}/{component}`)** — deb repositories can now publish the canonical suite layout in addition to (or instead of) the flat one, chosen per package at upload: `PUT /deb/{repo}/{path}?distribution=jammy&component=main` (component defaults to `main`) places the package under `dists/jammy/`, with per-distribution `Release`/`InRelease`/`Release.gpg` and `{component}/binary-{arch}/Packages{,.gz}` generated per component×architecture (empty combinations included, so a Release never references a missing index; arch-`all` packages fold into every concrete architecture). The upload path stays free-form — `Filename:` entries are repo-root-relative, so a `pool/` tree is conventional, not required. Uploads without `distribution` keep the existing flat behavior, both layouts can coexist in one repository, and deleting the last package of a distribution removes its whole `dists/` tree (stale signed indexes would otherwise keep advertising it). Sources line: `deb [signed-by=…] {url}/deb/{repo} jammy main`. Verified end-to-end against apt on Debian: update, install from two components, and hard rejection of an unverifiable InRelease.
- **rpm/deb repository reconcile (`POST /{rpm,deb}/{repo}/-/reindex`)** — heals a repository whose storage changed behind the API's back (filesystem-is-the-database, ADR-2): sidecars whose package is gone are dropped, packages with no sidecar are parsed and adopted (same validation as the upload path — an invalid file fails the reconcile with 422 rather than being silently skipped), and the repo's indexes are rebuilt and re-signed under the publish lock. Returns JSON counts. Also serves as the re-sign hook after a signing-key change: reindex every repo and clients verify against the new key. The index regeneration internals are now callable without request state, groundwork for retention over rpm/deb.
- **Native Google Cloud Storage backend (`storage.mode = "gcs"`)** — previously GCS was reachable only through its S3-interoperability layer with static HMAC keys. The S3 backend is generalized into an `ObjectStorage` over the `object_store` trait (the S3 path is unchanged) plus a GCS constructor: bucket from `storage.bucket`, credentials resolved as explicit service-account JSON (`storage.gcs_service_account_path` / `NORA_STORAGE_GCS_SERVICE_ACCOUNT_PATH`), then ambient `GOOGLE_*` env, then the instance metadata server — so GKE Workload Identity and GCE service accounts work with no key material. `storage.gcs_base_url` overrides the endpoint for emulators or Private Google Access (an `http://` override also skips request signing). `NORA_STORAGE_MODE=gcs`; `nora migrate` accepts `gcs` as source/destination. Same single-writer caveat as S3 for rpm/deb publishing. Verified end-to-end against real GCS: dnf and apt both install from a GCS-backed instance (#128 follow-on).
- **Streaming raw uploads** — `PUT /raw/{path}` no longer buffers the request body in memory: the body streams frame-by-frame to a temp file on the storage filesystem (O(frame) peak RAM), is hashed for the integrity pin, and commits via `put_from_path` — a same-filesystem rename on the local backend, a streaming multipart write on object stores. `raw.max_file_size` is enforced incrementally as frames arrive (plus a fast reject on an oversized declared `Content-Length`), so it now governs uploads of any size independent of `server.body_limit_mb`, which no longer applies to raw uploads. Conditional PUT semantics (`If-Match`/`If-None-Match`, ETag, immutability) are unchanged; a crashed or aborted upload leaves no temp file (RAII cleanup, verified in tests). The Docker blob-upload streaming helpers moved to shared registry code and Docker's digest verification reuses the shared file-hash path.

## [1.0.0] - 2026-07-13

### Added
- **`nora import` — one-shot migration from Artifactory & Nexus** — a stateless CLI (`nora import assess` / `nora import run`) that pulls repos + artifacts straight into NORA storage over HTTP, filesystem-resumable, as a single static binary with no mandatory runtime dependency. Forward-only source adapters (Artifactory AQL, Nexus continuation-token); each artifact streams through the proxy pipeline (peak RAM O(chunk)) with verify-before-commit fail-closed on checksum mismatch, full curation applied, and atomic commit — imported keys reuse the handlers' own key format so GC/retention/UI see them. Resume is an on-disk `.done` marker + NDJSON journal (no DB, ADR-2); reruns are idempotent. SSRF-guarded client (DNS-pinning, per-redirect-hop IP deny-check; blocks loopback/private/link-local/CGNAT/metadata incl. v4-mapped and NAT64). Optional `--with-permissions` emits an inert permission-proposal report (never live credentials, never above Read without `--grant-write`). On an S3 target the sha256 pin is not recorded — a loud WARN flags transfer-integrity-only, not at-rest. Full phased batch migration (#172) tracked post-1.0. (#599)
- **GPG-signed rpm/deb repository indexes** — closes the `[trusted=yes]` / `gpgcheck=0` gap (#128). A per-instance OpenPGP key (v4 Ed25519, the variant every deployed gpgv/gnupg verifier understands) is generated at first boot and persisted under `<storage.path>/.signing/nora.key` (owner-only, atomic write; `signing.key_path` / `NORA_SIGNING_KEY_PATH` overrides — required for S3 storage, where signing is otherwise disabled with a warning). Every repodata/index regeneration also writes `repodata/repomd.xml.asc` (rpm) and `InRelease` + `Release.gpg` (deb), fail-closed and ordered after the files they sign; public keys are served at `repodata/repomd.xml.key` and `pubkey.gpg`. Turning signing off removes stale signatures on the next regeneration (a mismatched leftover would hard-fail clients), and a present-but-corrupt key is a fatal startup error — never silently rotated. Verified end-to-end with verification enforced: dnf `repo_gpgcheck=1` (Fedora 41) and apt `signed-by` (Debian 12) both install and hard-reject a wrong key. `signing.enabled = false` restores the previous unsigned behavior.
- **RPM registry (yum/dnf, hosted)** — 14th format at `/rpm/`. Each `/rpm/{repo}/` is an independent hosted repository: `PUT {repo}/{name}.rpm` parses the package header server-side (pure-Rust `rpm` crate) and regenerates `repodata/` (repomd.xml + sha256-named primary/filelists/other.xml.gz); `DELETE` regenerates. Rebuilds run under the per-repo publish lock, fail closed, and prune unreferenced repodata generations. Repodata is unsigned — clients set `gpgcheck=0 repo_gpgcheck=0`; GPG signing is tracked in #128. Default-disabled (`NORA_RPM_ENABLED=true`), hosted-only. Verified end-to-end against dnf on Fedora 41 (#128).
- **Debian/APT registry (hosted flat repos)** — 15th format at `/deb/`. Each `/deb/{repo}/` is an independent flat repository (`deb [trusted=yes] {url}/deb/{repo} ./`): `PUT {repo}/{name}.deb` parses the control paragraph server-side (ar → control.tar.{,gz,xz,zst}; pure-Rust `ar`/`lzma-rs`/`ruzstd`, decompression bounded) and regenerates `Packages`, `Packages.gz`, and `Release`; `DELETE` regenerates. Rebuilds read per-package control sidecars under the per-repo publish lock and fail closed. Indexes are unsigned — clients use `[trusted=yes]`; GPG signing is tracked in #128. Default-disabled (`NORA_DEB_ENABLED=true`), hosted-only. Verified end-to-end against apt on Debian (#128).
- **Namespace-isolation refusals observable in Prometheus** — cross-namespace internal-artifact refusals are counted as a labeled metric for alerting (#821 follow-up, #823).

### Fixed
- **Token storage under systemd** — the relative default token-store path escaped the systemd sandbox and failed to persist; it now resolves correctly under a hardened unit (#818).
- **Bounded memory on large blob uploads** — Docker blob uploads stream to disk instead of buffering the whole layer, bounding peak RAM on large images (#819).
- **Isolated-namespace Docker miss returns 404, not 403** — a manifest/blob miss in an internal namespace no longer leaks existence via a 403 (#821, #822).
- **Upstream URL scrubbed from ansible/nuget rewrites** — slash-escaped upstream URLs are stripped so proxied Ansible/NuGet responses don't leak the origin (air-gap hygiene) (#385, #824).
- **UI** — corrected Russian labels and a zero-dependencies footer note (#820).

## [0.9.7] - 2026-07-05

### Added
- **Admin-gated admin-token minting (`POST /api/v1/admin/tokens`)** — a dedicated route, reachable only behind the `/api/v1/admin/` gate (`auth::is_admin_path`), that mints an API token of any role including `admin` for a given subject without the `auth.admin_users` self-service check. Anonymous, `anonymous_read`, Basic-auth (no role) and Read/Write callers are denied fail-closed before the handler; `ttl_days = 0` is rejected and every mint is audit-logged (actor, target, role, ttl — never the token). `auth.admin_users` (`NORA_AUTH_ADMIN_USERS`) thus becomes a bootstrap-only fallback on the unchanged public `POST /api/tokens` route, so GHSA-78cx-cfhm-rgmx stays closed; with auth disabled the route returns `503` (#746, #808).
- **`npm audit` proxied to upstream for remote repos** — `npm audit` POSTs to `/-/npm/v1/security/advisories/bulk` (npm7) or `/-/npm/v1/security/audits/quick` (npm6), which previously hit the `405` fallback and failed. NORA keeps no advisory database, so for a proxy repo it now forwards the request to the configured upstream and returns the response verbatim. Both audit POSTs are read-eligible under `auth.anonymous_read`, so anonymous `npm audit` works wherever anonymous install does; non-audit npm POSTs stay gated. Under an active `internal_namespaces` filter the `bulk` request strips internal-package keys before forwarding and fail-closes (`200 {}`) on any body it cannot verify, the gzipped `quick` lockfile is refused wholesale, the client `Authorization` is never forwarded, and the body is bounded at 8 MB; upstream 5xx/network → `502`, circuit-open → `503`, no proxy configured → `200 {}` (#597, #805).
- **S3 virtual-hosted-style addressing (`storage.s3_virtual_hosted`, `NORA_STORAGE_S3_VIRTUAL_HOSTED`)** — some S3-compatible providers reject signed path-style requests (Alibaba Cloud OSS answers `403 SecondLevelDomainForbidden`), which made the S3 backend unusable there because the addressing style was hardcoded to path-style. A new default-off toggle threads through `Storage::new_s3` / `S3Storage::new` into `AmazonS3Builder::with_virtual_hosted_style_request`; when enabled, `object_store` uses the configured endpoint verbatim, so it must include the bucket host. Default (`false`) preserves current path-style behavior (#795, #798).
- **Chinese (Simplified) UI translation** — a `中文` entry in the language switcher backed by a full `zh` translation table; language detection now normalizes BCP-47 / POSIX tags to their primary subtag, so `zh-CN`, `zh-Hans` and `ru_RU.UTF-8` resolve correctly (#788).

### Fixed
- **Terraform Provider Network Mirror Protocol** — NORA served only the Terraform Registry Protocol, but its own docs told users to configure `network_mirror`, which speaks the separate Provider Network Mirror Protocol, so every `terraform init` returned `404 "provider … not found in any of the search locations"`. Two mirror endpoints (`GET /terraform/{hostname}/{ns}/{type}/index.json` and `…/{version}.json`) are added as thin adapters over the existing registry-protocol handlers; `{version}.json` runs `check_download` (curation/blocklist parity) and namespace isolation, archive URLs route through NORA's cached/quarantined binary download, per-platform metadata is fetched concurrently, and hashes are `zh:<sha256>` from upstream metadata, fail-closed (a platform with no resolvable shasum is omitted, never served unhashed). The single configured upstream and mirror-mode integrity (Terraform skips origin GPG in mirror mode; NORA does not verify `SHA256SUMS.sig`) are documented as accepted limitations in `COMPAT.md` (#801, #802).

### Security
- **bcrypt `0.19.0` → `0.19.2` (RUSTSEC-2026-0199)** — `bcrypt::verify()` could panic on a 60-byte hash string carrying multi-byte UTF-8 at certain positions (DoS). NORA calls it in `auth/htpasswd.rs` with an operator-controlled hash (not wire-reachable), but the bump clears the advisory repo-wide; lockfile-only (#803).
- **quick-xml `<0.41` DoS advisories (RUSTSEC-2026-0194/-0195) accepted** — transitive via `object_store` (S3 XML parsing); no `object_store` release resolves it yet. Exposure is low (XML comes from the operator-configured S3 backend, not attacker input), so both are ignored in `cargo-audit` and `cargo-deny` with the upgrade path tracked in #799 (#800).

## [0.9.6] - 2026-06-27

### Added
- **Anonymous Docker pull (`auth.docker_anon_pull`, `NORA_AUTH_DOCKER_ANON_PULL`)** — a dedicated, default-off switch that serves `docker pull` without `docker login`. With auth enabled, an anonymous `GET /v2/` returns a `401` Basic challenge (so `docker login` works); under `anonymous_read = true` the manifest/blob reads themselves were served anonymously, but the `/v2/` ping still challenged. Whether a logged-out `docker pull` then succeeded depended on the client's image store: Docker's **containerd** image store tolerated the `/v2/` challenge and pulled anonymously, while the **classic** docker/distribution store cached the Basic challenge and aborted with `no basic auth credentials` (#778). When `docker_anon_pull = true`, the `/v2/` ping returns `200` so anonymous pull works **uniformly for both stores**, and manifest/blob/tag reads are served without auth; writes (push/delete) still require a token, `/v2/_catalog` stays authenticated (no anonymous repository enumeration), and a request that carries an `Authorization` header is still validated (so `docker login -u token -p <nra_…>` and audit attribution keep working). The switch is independent of `anonymous_read`, so serving Maven/raw/npm anonymously never exposes container images. **Behavior change:** anonymous access to Docker `/v2` read endpoints is now governed solely by `docker_anon_pull`. Deployments that pulled images anonymously under `anonymous_read = true` (containerd image store) must set `docker_anon_pull = true` to keep that working. Clients built on `containers/image` (skopeo/podman/buildah) read auth parameters only from the `/v2/` ping, so their *authenticated* operations degrade while the switch is on — keep it off if you need both anonymous pull and authenticated operations for those clients (#778).
- **Upstream circuit-breaker state in `/health`** — the `/health` response gains an `upstreams` section, one entry per enabled proxy registry, so operators without Prometheus/Grafana can see which upstreams are reachable (previously this was only on the `nora_circuit_breaker_state` gauge). Each entry reports `status` — `closed` / `open` / `half_open` (mirroring the gauge labels), or `disabled` when the circuit-breaker feature is off (the default) — plus `failure_count` and `last_failure_seconds_ago`. The state is read from the breaker's cached in-memory snapshot, so `/health` never performs a live upstream probe and stays fast and non-blocking; an enabled registry with no recorded breaker yet defaults to a healthy `closed`. The OpenAPI `HealthResponse` schema is updated to match (#773).

### Fixed
- **A present-but-empty `[<registry>]` table now keeps the default upstream** — npm/pypi `proxy` and maven/docker `proxies`/`upstreams` used a bare `#[serde(default)]` that deserialized to `None`/`[]`, diverging from the `Default` impl's real upstream. Writing `[npm]` (or `[pypi]`/`[maven]`/`[docker]`) in `config.toml` to set, say, a timeout — without restating the proxy key — silently disabled proxying for that registry, while omitting the table entirely kept the upstream. The serde field-default is now single-sourced with the `Default` impl, and a guard test asserts this for every registry section so the class cannot recur. **Behavior change:** if you relied on a present-but-proxy-less table to run a registry local-only (air-gapped), set the proxy env var to empty instead — `NORA_NPM_PROXY=""`, `NORA_PYPI_PROXY=""`, `NORA_MAVEN_PROXIES=""`, `NORA_DOCKER_PROXIES=""`.
- **Docker is now counted in the proxy and quarantine config guards** — two hand-rolled per-registry checks in config validation (the `min_release_age`-needs-quarantine guard and the "any quarantine active" check) enumerated registries by hand and omitted Docker. A Docker-only proxy with `min_release_age` and no quarantine was not flagged, and a Docker-only `[curation.docker] quarantine` was validated incorrectly. Both now derive from a single compiler-exhaustive match over the registry set, so no registry can be silently dropped again (#765).
- **`cargo publish` against the Cargo registry no longer 404s** — the sparse-index `config.json` advertised its `api` base as `{base}/cargo/api`. Cargo appends `/api/v1/...` to that base, so publish requests went to `/cargo/api/api/v1/crates/new` and returned `404`. The advertised `api` base is now the registry mount (`{base}/cargo`), so Cargo builds `/cargo/api/v1/crates/new` and resolves to the mounted route; tests cover both the metadata and publish routes derived from the `config.json` api base (#783).

### Security
- **A per-registry-only quarantine now loads its durable store** — the digest-quarantine store was loaded only when the *global* `curation.quarantine` was set. A Docker-only `[curation.docker] quarantine` got an empty (non-durable) store: after a restart the on-disk first-seen records were ignored, so a still-young, already-cached digest was served before its hold expired. The store now loads whenever any quarantine — global or per-registry — is active (#765). **Behavior change:** an explicit global `curation.quarantine = "off"` no longer loads the store (it has no effect to enforce); set a real mode (`observe`/`enforce`) where you want enforcement.

### Performance
- **Index rebuild drops the per-key `stat()`** — rebuild walked `storage.list()` and then issued a separate `storage.stat()` per key for size/mtime; on S3 that `stat()` is a HEAD, so rebuilding N objects cost 1 LIST + N HEADs, all under the per-registry rebuild lock — the first reader after an invalidation blocked for the whole serialized round-trip. A new additive `StorageBackend::list_with_meta()` reuses the size/mtime the directory walk (local) or LIST response (S3) already carries, so the rebuild pays zero extra HEADs. The default trait impl falls back to `list()` + per-key `stat()`, so every other backend stays correct, and gc/retention/backup/mirror keep using `list()` unchanged; a counting-backend test asserts the rebuild makes zero per-key `stat()` calls (#759).

## [0.9.5] - 2026-06-19

### Security
- **First-seen digest-quarantine generalized to every proxy registry** — the unspoofable first-seen cooldown (previously Docker-only) now guards all 11 proxy registries (npm, PyPI, Cargo, Go, Maven, RubyGems, NuGet, Conan, pub.dev, Terraform, Ansible). `min_release_age` on a proxy path now defers to quarantine, because upstream publish dates are unsigned and several registries expose none. **Breaking:** enabling `min_release_age` on an enabled proxy now requires an active quarantine (or `server.trust_upstream_dates` where a real upstream date is available); a min-age-only proxy policy is rejected at startup (#741, #742).
- **Release-age freshness honored with `trust_upstream_dates` (#748)** — under #742, `min_release_age` defers to quarantine, which holds on NORA's own clock, so a provably-old artifact was held as "new to this mirror" regardless of its release date. When `server.trust_upstream_dates` is set and the registry supplies a date, the quarantine now seeds first-seen from the trusted upstream release date — an artifact older than the TTL matures immediately and is served, while a fresh one is still held. Wired for every dated proxy registry: PyPI (PEP 691 / PEP 700 `upload-time`), npm, Cargo, Go, NuGet, Conan, pub.dev, Maven (Central search API), RubyGems (v1 versions API), Ansible (Galaxy `created_at`) and Terraform (registry.terraform.io `/v2` `published-at` — the standard provider protocol carries no date). Each upstream-date path is gated on `trust_upstream_dates` (spoofable, opt-in); hosted artifacts use cached-metadata mtime. The date is obtained on the artifact download path itself — Cargo self-primes `metadata.json` there (a `cargo build` resolves via the sparse index and never hits `/api/v1/crates/{name}`, so the date would otherwise never be cached), mirroring PyPI's date self-prime. Docker stays on NORA's own clock (digest-addressed, no trusted date). Internal-namespace coordinates are never sent to a hardcoded public date source (Maven Central search, registry.terraform.io `/v2`) — the date query is skipped for internal namespaces (#68/#733). Note: Maven, RubyGems and Terraform query their date source per download request (not cached like PyPI/Cargo/Ansible); this fires only under `trust_upstream_dates` and is timeout-bounded and fail-safe — caching is a tracked follow-up.
- **Docker digest-quarantine bypass fixed (GHSA-4j4m-fchf-gr9r)** — layer/config blobs were served on every path (`Range` and full cache-hit, proxy-stored, proxy temp-file) and via `HEAD` without a quarantine check, and a local push could pre-mature a future upstream digest through the shared ledger key. Blob serves are now gated, and `record_trusted` was removed so the ledger records only proxy-fetched content (CWE-693, CWE-345).
- **Token-management broken access control fixed (GHSA-78cx-cfhm-rgmx)** — the token-management endpoints (`/ui/tokens`, `/api/ui/tokens`, and the public `/api/tokens/revoke`) authenticated the caller but never authorized them, so any write-capable bearer/OIDC identity could enumerate and revoke other users' tokens (including admin and service tokens), and a read identity could enumerate them. List and revoke are now owner-scoped — a non-admin acts only on its own tokens, while admins still manage all — and a non-owned id returns `404` (not `403`) so a caller cannot probe which ids exist (CWE-862).
- **Admin-token self-escalation blocked (GHSA-78cx-cfhm-rgmx)** — the public `POST /api/tokens` route minted whatever role was requested, so any htpasswd account could self-mint an `admin` token. **Breaking:** an `admin` token may now be minted via this route only by an account listed in `auth.admin_users` (`NORA_AUTH_ADMIN_USERS`), which is empty by default; read and write tokens are unaffected. If you rely on this route to create admin tokens, set `NORA_AUTH_ADMIN_USERS=<your-admin-user>` before upgrading (CWE-862).

### Added
- **Admin storage reindex** — `POST /api/v1/admin/reindex` (admin-role token only) refreshes the in-memory indexes from storage so the UI reflects artifacts copied in out-of-band (rsync, Unison, BTRFS send/receive, S3 sync) without a container restart or a dummy client pull. Optional `?registry=<name>` scopes the rebuild to one registry (unknown names return `400`); the rebuild runs in the background and the call returns `202 Accepted`. Repeated calls are debounced (`429` + `Retry-After`). The index is process-local, so under a multi-replica deployment the call refreshes only the replica that served it — reindex each replica or roll the deployment (#735).
- **`server.trust_upstream_dates`** — opt-in flag that lets `min_release_age` use a real upstream publish date where one is cached (e.g. npm `time`), as an enhancement to — not a substitute for — quarantine (#729).
- **npm `/-/whoami` endpoint** — token-based identity so `npm whoami` resolves against a NORA token (#720).
- **`auth.admin_users` (`NORA_AUTH_ADMIN_USERS`)** — a comma-separated list of htpasswd usernames permitted to mint `admin`-role tokens via `POST /api/tokens`; the bootstrap for admin designation (GHSA-78cx-cfhm-rgmx).

### Fixed
- **Index rebuild no longer caches a failed storage scan as a fresh empty result** — if the storage listing errored mid-rebuild, the index was cached empty *and* clean, so the UI could report zero artifacts on healthy data until the next write. A failed scan now leaves the index dirty and retries on the next read (#735).
- **Partial `config.toml`** — missing `[server]`, `[storage]`, or fields like `host`/`port` no longer prevent startup; serde defaults are applied for all unset values.
- **Container image no longer overrides `config.toml`** — the image shipped config *values* (`NORA_PUBLIC_URL`, `NORA_PORT`, `NORA_STORAGE_PATH`, `NORA_AUTH_TOKEN_STORAGE`) as baked `ENV`, which silently won over a user-provided `config.toml` (env has the highest precedence in `Config::load`). Defaults now ship as a file (`/etc/nora/config.toml`, loaded via `NORA_CONFIG_PATH`); a bind-mounted `config.toml` takes full effect. Only `NORA_HOST` stays in `ENV` so binding survives a partial mounted config and the container stays reachable (#719).
- **Namespace isolation now covers every proxy registry's metadata path** — `internal_namespaces` (the dependency-confusion defense, always active) previously gated only the download/tarball path, so a metadata / index / version-list / search request for an internal-namespace package leaked its name upstream on every proxy registry except npm. The guard now runs on the metadata path of PyPI, Cargo, Maven, Go, NuGet, Conan, pub.dev, Terraform, Ansible and RubyGems — and on the NuGet/Conan search query — serving any locally-published or cached copy first and blocking only the genuine upstream fetch (no leak, and no false 403 on a locally-published internal package). The npm TTL-stale metadata refetch is also guarded, closing a residual of #725.
- **Locally-published internal packages are served instead of being blocked** — `internal_namespaces` is documented as "never proxied *upstream*", but `check_download` ran the always-on namespace filter *before* the local serve, so a mixed proxy+host instance returned 403 for its **own** internal packages on every download path (npm, PyPI, Cargo, Maven, Conan, RubyGems, NuGet, pub.dev, Go, Ansible, Docker, raw) and on the NuGet `registration_index`, pub.dev `package_listing` and RubyGems `compact_index` metadata paths. An internal name now serves any local/cached copy first and blocks only the genuine upstream fetch; an internal name with no local copy is still blocked and never proxied. Non-internal behavior is unchanged (#733).
- **Enforce mode requires at least one active control** — `curation.mode = enforce` no longer hard-requires `allowlist_path`; a blocklist-only, min-release-age-only, or quarantine-only policy is valid, and enforce is rejected only when no control of any kind is configured (#740).
- **Basic-auth accepts an API token as the password** — clients sending an API token over HTTP Basic auth (`user:<token>`) are now authenticated, matching the token-in-header behavior (#737).
- **Crash durability** — the parent directory is `fsync`'d after the atomic rename, so a published artifact survives a power loss immediately after write (#723).
- **npm scoped-package publish** — scoped attachment filenames (`@scope/name`) are normalized, so the tarball is stored and served under the correct key (#724).
- **npm `whoami` response** — serialized via `serde_json` instead of `format!`, avoiding malformed output on unusual usernames (#722).

## [0.9.4] - 2026-06-13

### Added
- **Multiple PyPI upstream proxies** — `NORA_PYPI_PROXIES` (or `[pypi].proxies`) configures an ordered list of upstreams. The order is the precedence — the first upstream that lists or serves a file wins, like pip's `--index-url` ahead of `--extra-index-url`; locally cached/uploaded files win over all upstreams. The mount-points table in the UI lists every configured upstream (#663, #706).
- **Dual-stack IPv4+IPv6 bind** — the `::` wildcard now accepts both address families (`IPV6_V6ONLY` cleared via socket2), with a `0.0.0.0` fallback when IPv6 is unavailable, so the default container bind serves both (#696).
- **Docker OCI single-POST monolithic blob upload** — `POST /v2/<name>/blobs/uploads/?digest=...` is now supported per the OCI Distribution spec (#698).
- **Docker Range requests for blob GET** — `Range` / `206 Partial Content` enables resumable image pulls (#657).
- **`nora healthcheck` CLI subcommand** — a dependency-free loopback probe for a Docker `HEALTHCHECK`; it ignores `HTTP_PROXY` and probes IPv4 loopback so it reaches a wildcard or `0.0.0.0` bind (#695, #701).
- **Compile-time integrity witnesses (typestate pilot)** — served artifacts carry a type-level proof that their hash-pin was discharged at the serve site; rolled out to the buffered-serve path (#666, #674).
- **Conditional-request revalidation for mutable/stale metadata** — Docker tags, the Cargo sparse index, Maven metadata, Go version listings, npm packuments, and Ansible / Gems / Conan / NuGet / Pub package metadata now revalidate against upstream (`If-None-Match` / TTL) before serving from cache instead of serving blindly stale (#639, #641, #643, #646, #647, #669, #670, #671, #672, #673).
- **Single-flight upstream coalescing** — concurrent cache-miss fetches for the same artifact collapse into one upstream request (#618); npm metadata revalidates with `If-None-Match` on TTL expiry (#617).
- **Per-registry observability** — per-registry artifact and storage gauges plus process uptime (#637), and curation allow/block decisions exposed via Prometheus (#636).
- **Configurable token-verify cache TTL** (`NORA_AUTH_TOKEN_CACHE_TTL`) — bounds the cross-replica token-revocation window (#668).
- **Operator re-pin recovery** — a CLI path to re-pin integrity-failed artifacts after the operator verifies them (#620).
- **Startup safety warnings** — NORA warns loudly when running without authentication (#635) and when `public_url` is unset on a loopback bind (#591).
- **Docker `default_action = deny`** — reject image names that match no configured upstream rule (#572).

### Changed
- **Dashboard counters are served from the Prometheus registry** instead of a separately-persisted `metrics.json` — the on-disk copy and its periodic write are gone, so the UI and `/metrics` can no longer disagree, and the figures are "since restart" (shown via a hover tooltip on the affected stat cards) (#626, #703, #706).
- Streamed Docker blob downloads no longer buffer the full blob in RAM (#580, #589).
- `serve-stale` behavior is aligned across all registry handlers (#576, #577).
- Client-facing URL construction (service-index rewriting, UI install commands, `docker pull`) is centralized in `ServerConfig::public_base_url()` / `public_host()`, replacing three divergent inline copies (#594).
- Instrumented the buffered `get()` integrity-verify cost (`nora_storage_verify_duration_seconds`) for capacity planning (#619).

### Fixed
- **Dashboard / UI** — the sidebar nav lists only enabled registries instead of all formats (#704, #705); real on-disk dashboard stats instead of virtual/double-counted figures (#621); search added to the Maven/Go browsers to match the list-page contract (#622).
- **Reverse-proxy sub-path mounts** — UI self-links, static assets, inline `fetch` calls, redirect `Location` headers, and the API-docs / Swagger URLs are now prefixed with the path component of `public_url`; root-vhost deploys are unaffected (the prefix is empty, a no-op) (#685, #686, #690). The UI `docker pull` command uses the bare host authority, and the IPv6 fallback base URL brackets the address (`http://[::1]:4000`).
- **PyPI** — percent-encoded filenames (e.g. `+cuXXX` wheels published as `%2B`) now match when proxying a custom index, instead of 404ing (#699).
- **Docker** — deleting a manifest by digest also removes tags that resolve to it (#697); manifest blob references are validated and tag writes serialized on push (#656); upload temp files orphaned by a write failure are swept on the periodic sweep, not only at boot (#683, #684); the release-image `HEALTHCHECK` uses `127.0.0.1` and supports IPv6 binds (#569, #570, #573).
- **Cargo** — the sparse-index rebuild is all-or-fail (a read error aborts instead of publishing a truncated/empty index and silently dropping versions) and regenerates from per-version entries instead of read-modify-write (#681, #682, #651).
- **npm** — the packument is regenerated from per-version keys instead of read-modify-write (#649).
- **Storage integrity** — `get()` fails closed on a hash-pin mismatch (#582, #600); hash-pin writes are durable and recorded before `put()` returns (#604, #613, #633); the streaming Docker-blob serve verifies the digest while streaming and aborts on tamper (#632); `health_check` write-probes the backing store instead of only checking the directory exists (#634).
- **GC** — a grace period stops the collector deleting blobs belonging to in-flight pushes (#584, #611).
- **Circuit breaker** — a stalled half-open probe is released instead of wedging at `503` (#585, #607); a 4xx probe recovers without masking real failures (#606, #614); probe reports are fenced by generation so a stale "lost" probe can't flip state (#667).
- **Backup** — the archive is published durably via temp file + `fsync` + rename (#678).
- **Observability** — the upstream-URL leak detector excludes NORA's own admin/UI/observability surface (`/api/`, `/api-docs`, `/ui`, `/health`, `/ready`, `/metrics`), counting each skip as `nora_leak_detection_skipped_total{reason="own_surface"}`, so `nora_response_upstream_url_leak_total` reflects only genuine proxy-response leaks and is alertable (#624).
- **Secrets** — the env provider preserves `VarError` context in errors (#592).

### Security
- **Min-release-age quarantine now fails closed on an unknown publish date** — `MinReleaseAgeFilter` returned `Skip` (defer, ultimately allow) when a package's publish date could not be determined, so an artifact whose age cannot be verified bypassed the quarantine. This was the one fail-open path in an otherwise fail-closed curation engine (the config layer already rejects `on_failure = "open"`). An unknown date is now blocked when the quarantine is active for that registry (threshold > 0); a registry with the quarantine disabled (threshold `0`) still defers (#679, #680).
- **Curation fails closed on a malformed SIGHUP policy reload** — a bad hot-reload no longer swaps in a broken engine; the active policy is kept (#586, #605).
- **Mirror verifies content digests before pushing** — both the manifest digest and each blob's SHA-256 are verified against the requested digest before a mirrored artifact is written (#587, #608, #609, #615).
- **OIDC `namespace_scope` is now enforced on writes** — it was previously parsed and documented as a per-provider access control but never applied at runtime (fail-open, #583). A provider's `namespace_scope` now restricts which artifact namespaces its tokens may publish to, across docker, raw, npm, maven, pypi and cargo. Matching is segment-aware (`myorg/*` matches `myorg/repo` but never `myorg-evil/...`; use `myorg/**` for everything under `myorg/`).
  - **BREAKING (behavioral):** if a provider's `namespace_scope` is set to anything other than `["*"]`, out-of-scope writes from that issuer now return `403`. The default `["*"]` is unchanged and remains a no-op, so deployments that never set the field are unaffected. **Check your OIDC config before upgrading.**
  - To stage the rollout, set `namespace_scope_enforcement = "audit"` on the provider: out-of-scope writes are allowed but logged and counted as `would_deny` via the new `nora_auth_namespace_scope_total{provider,decision}` metric. Switch to `"enforce"` (the default) once the metric is clean.
  - Scope applies to OIDC identities only; opaque (`nra_`) tokens and Basic auth are unaffected. Reads are never gated.

## [0.9.3] - 2026-05-30

### Security
- **Null byte rejection middleware** — new outermost layer returns 400 Bad Request for URL paths containing `\0`, `%00`, or `%2500`; previously caused 500/panic in handlers (#565)
- **Path traversal hardening** — additional guards against `../` and symlink-based traversal (#560)
- **Rate limit inversion fix** — rate limiter no longer inverts allow/deny logic in certain edge cases (#560)
- **javascript: URI injection** — metadata links with `javascript:` scheme are now stripped (#522, #546)
- **Reflected XSS in install commands** — UI install commands are now HTML-escaped (#521, #545)
- **Invalid quarantine/curation/audit mode values rejected** — fail-closed on unknown values (#524, #548)
- **Credential fields migrated to ProtectedString** — secrets zeroed on drop, excluded from Debug (#523, #547)
- **Dependency update: tar 0.4.45 → 0.4.46** — fixes PAX header desynchronization (GHSA-3pv8-6f4r-ffg2)

### Fixed
- **Cargo proxy User-Agent** — set `nora/<version>` User-Agent on the shared HTTP client; crates.io returns 403 without it (#565)
- **Docker TOCTOU race** — upload session creation now uses atomic file operations; orphaned temp files cleaned on startup (#530, #554)
- **Docker blob HEAD check** — use `stat()` instead of full `get()` for HEAD requests; fix `Bytes` refcount on proxy clone (#526, #550)
- **npm publish with corrupt metadata** — reject publish when existing metadata JSON is malformed (#533, #558)
- **Terraform serve-stale** — serve cached metadata when upstream is unreachable (#532, #557)
- **Go Cache-Control** — use `is_mutable` flag instead of `content_type` for header selection (#531, #556)
- **S3 key roundtrip collision** — use `%40` encoding for `@` in S3 storage keys (#534, #559)
- **GC metadata serialization** — serialize metadata cleanup with `publish_lock`, make `put()` atomic (#529, #553)
- **StorageBackend::list()** — now returns `Result` instead of panicking on I/O error (#528, #552)
- **Auth token cache key alignment** — insert and lookup use the same key format (#527, #551)
- **Auth CIDR prefix=0 overflow** — handle arithmetic overflow in TrustedProxies parsing (#525, #549)
- **Base URL wildcard host** — fail-fast on startup if host is `0.0.0.0` without `NORA_PUBLIC_URL` (#510, #511, #512)
- **Metrics body size_hint** — leak detection guard uses `size_hint` instead of `content_length` (#517, #519)

### Changed
- **Config refactor** — `config.rs` split into per-registry config modules for maintainability (#484, #564)
- **AppState Clone** — `AppState` now implements `Clone` for Axum `FromRef` decomposition (#483, #516)
- **Proxy fetch newtypes** — replaced stringly-typed proxy parameters with newtypes (#482, #515)
- **LazyLock migration** — replaced `lazy_static!` with `std::sync::LazyLock` (#373, #480, #514)
- **LOCK-SAFE annotations** — all cache-through proxy functions annotated with lock safety guarantees (#518, #520)
- **Rust toolchain pinned to 1.96.0** (#555)

### Added
- **Playwright E2E contract tests** — typed contracts for all 13 registry UI pages, visual regression screenshots (#565)
- **1204 tests** (up from 1086 in v0.9.2)

### Breaking
- **`NORA_PUBLIC_URL` required** when `host=0.0.0.0` — prevents misconfigured URL rewriting. Set `NORA_PUBLIC_URL=https://your-domain.com` in your environment. (#510, #512)

## [0.9.2] - 2026-05-23

### Added
- **Prometheus P0 metrics** — `nora_downloads_total`, `nora_uploads_total`, `nora_storage_bytes`, `nora_cache_requests_total`, `nora_upstream_request_duration_seconds` histogram with per-registry labels (#431, #432, #443)
- **Grafana dashboard** — production-ready dashboard JSON in `dist/grafana-dashboard.json` with documentation (#436, #437)
- **Ansible Galaxy v3 compliance** — pagination forwarding, artifact route alias, spec name validation (#433, #434, #438, #444, #445)
- **.deb/.rpm packaging** — `nfpm` configuration for native Linux packages (#209, #435)
- **Circuit breaker gauge initialization** — `nora_circuit_breaker_state` emits 0 (CLOSED) at startup for all enabled registries (#441)
- **PyPI URL-rewrite tests** — 11 tests covering trailing-slash and double-slash regressions (#387)
- 1086 total tests (up from 1049)

### Fixed
- **npm upstream URL leak (P0 security)** — metadata responses no longer expose `registry.npmjs.org` URLs (#439)
- **Cargo sparse index `api` field** — `config.json` now returns correct `/cargo/api` path instead of `/cargo` (#442)
- **PyPI trailing-slash URL rewrite** — response body URLs no longer contain double-slash `//simple` (#387)

### Changed
- Dashboard screenshot updated to v0.9.2 with populated metrics panels (#429, #430)
- README and SECURITY.md synced with v0.9.2 (#428)

## [0.9.1] - 2026-05-21

### Added
- **NuGet gzip registration** — `RegistrationsBaseUrl/3.6.0` responses compressed with gzip per NuGet V3 spec (#421)
- **NuGet semVerLevel filtering** — search and autocomplete hide SemVer 2.0 packages when `semVerLevel` not specified (#421)
- **NuGet service index generation** — generate service index from scratch instead of rewriting upstream, ensures all `@id` URLs point to Nora (#404, #405)
- **NuGet Chocolatey/PowerShell aliases** — `/chocolatey/` and `/powershell/` path aliases for NuGet V3 endpoints (#412, #419)
- **NuGet local autocomplete fallback** — autocomplete works in air-gap mode using cached package index (#414, #417)
- **NuGet serve-stale** — serve cached metadata when upstream is unreachable, with `X-Nora-Stale` header (#409, #410, #411)
- **NuGet deprecation/vulnerability pass-through** — registration responses preserve deprecation and vulnerability metadata from upstream (#425)
- **Cargo ETag + HTTP 304** — sparse index responses include SHA-256 ETag; `If-None-Match` returns 304 Not Modified (#397)
- **Upstream URL leak detection metric** — Prometheus counter `nora_upstream_url_leak_total{registry, leak_type}` fires when response bodies/headers contain upstream registry URLs (#386, #426)
- **NuGet E2E test suite** — 11 dotnet client fixture projects covering restore, analyzers, source generators, native RID, SemVer2, version ranges, case insensitivity, lock files, deep transitive deps, and Chocolatey alias

### Fixed
- **NuGet URL rewriting** — registration index/page `@id` and `packageContent` URLs no longer leak `api.nuget.org` (#388, #392, #393, #394, #400)
- **NuGet background fetch** — index fetch routed through `proxy_fetch_text` to respect proxy and circuit breaker settings (#413, #416)
- **NuGet upstream URL stripping** — strip path component from upstream proxy URL to prevent double-path (#407, #408)
- **NuGet serve_stale config** — respect `serve_stale` config flag in search/autocomplete fallback (#423)
- **PyPI PEP 691 typed structs** — replaced ad-hoc JSON manipulation with typed Serde structs for spec conformance (#390, #398)
- **PyPI file hash key** — renamed `digests` to `hashes` to support PEP 691 specification (#389, #399)
- **npm scoped package tarball key** — correct tarball storage key for `@scope/package` in UI detail view (#402, #403)
- **Air-gap URL leaks** — fixed upstream URL leaks across NuGet, Terraform, and Ansible registries (#400)
- **Curation test serialization** — serialize env-override tests with mutex to prevent flaky parallel failures (#406)

### Changed
- **NuGet search endpoint discovery** — dynamically discover search/autocomplete endpoints from upstream service index instead of hardcoding (#370, #418)
- **NuGet metadata proxy timeout** — reduced from default to 2s for faster fallback to cache (#415, #420)
- **URL-leak invariant tests** — added URL-leak detection tests for NuGet and npm registries (#390, #395)
- 1049 total tests (up from 994)

## [0.9.0] - 2026-05-16

### Added
- **OIDC / Workload Identity** — zero-secret auth for GitHub Actions and GitLab CI JWT tokens (#342)
- **Cache-Control completeness** — extend caching headers to all remaining registries (#340)
- **Docker streaming blob uploads** — chunked upload processing eliminates OOM on large images (#368)
- **Docker path-based upstream routing** — route pulls to specific upstreams by image path prefix (#365)
- **Docker metadata TTL + stale-while-error** — cached manifests revalidate against upstream after configurable TTL; serve stale on upstream failure (#311)
- **Docker/OCI mirror namespacing** — per-upstream namespace prefix isolates storage keys, with lazy migration from legacy flat layout (#323)
- **Per-registry circuit breaker overrides** — `[circuit_breaker.overrides."registry:url"]` allows custom thresholds per upstream (#339)
- **Streaming read_timeout for Docker blobs** — per-chunk timeout prevents stuck connections on large layer downloads (#341)
- **Hot reload for curation policy** — SIGHUP reloads blocklist/allowlist without restart using lock-free ArcSwap (#343)
- **linux/arm64 support** — multi-platform Docker images and binary releases for ARM64 (#193)
- **Production deployment files** — `deploy/docker-compose.prod.yml` and `deploy/nora.service` systemd unit (#307)

### Changed
- **Manifest response builder** — extracted `manifest_response()` helper, removing 3 duplicate return paths in Docker registry (#338)
- **Env var naming convention** — shortened variables to `NORA_{SECTION}_{FIELD}` pattern (under 30 chars), e.g. `NORA_TF_*`, `NORA_CURATION_INTERNAL_NS`

## [0.8.4] - 2026-05-15

### Fixed
- Add Content-Length header to `library/` fallback manifest response (#337)
- Docker 3+ path segments (`org/team/app`) routed correctly (#309)
- GC blob ordering — blobs deleted before manifests to prevent dangling references (#305)
- GC graceful SIGTERM — flush pending deletions on shutdown (#306)
- AuditLog singleton — single instance instead of duplicate per registry (#308)
- UI mount points table shows all configured upstreams (#312)
- Token owner set to real authenticated user instead of "admin" (#322)
- Race conditions, non-atomic writes, and version sorting (#318, #334)
- Log storage write failures instead of silently discarding (#317, #332)
- Security hardening — health endpoint sanitization, auth warning, Docker realm validation (#330)
- Security hardening — XSS protection, injection prevention, input validation (#319, #335)
- Raw registry Cache-Control changed from `immutable` to configurable `no-cache` default (#302, #329)
- NuGet: use shared http_client for flatcontainer index fetch (#331)
- Catch panics in background cache tasks, consolidate Go registry spawns (#333)
- Log audit write and serialization failures instead of swallowing (#321, #327)
- Write `.crate` tarball before sparse index to prevent zombie versions (#316, #328)
- Move blocking file I/O out of upload session lock scope (#313, #326)
- Use proxy-aware client IP in token API rate limiting (#314, #325)
- Flush token `last_used` on graceful shutdown (#304, #324)

### Changed
- README and ROADMAP synced with current state (#344)
- Configuration reference updated with raw `cache_control` docs (#303)

## [0.8.3] - 2026-05-13

### Added
- Outbound HTTP/SOCKS5 proxy support (#296)
- Structured audit log with configurable output (#286)
- Raw registry RFC 9110 conditional PUT (#278)
- Raw registry POST /raw/-/reindex endpoint (#276)
- Reverse proxy setup guide (#275)

### Fixed
- Duplicate library/ prefix block in Docker download_blob (#297, #285)
- Security hardening: HTML escape, brute-force, realm validation (#292)
- Warn-level log when all proxy upstreams fail (#284)
- Log all silent storage and proxy errors (#282)
- PyPI: merge upstream and local files in simple index (#295)
- Flaky quarantine persistence test under tarpaulin (#299)
- OpenAPI 429 docs, 405 with Allow header (#279)

### Changed
- 994 total tests (up from 910)

## [0.8.2] - 2026-05-07

### Fixed
- **TTL race condition** — unified TTL semantics across registries; repo_index invalidation no longer races with concurrent publishes (#266)
- **NuGet autocomplete leak** — `SearchAutocompleteService` URLs in service index now rewrite to NORA instead of leaking to `azuresearch-*.nuget.org`. New `/nuget/v3/autocomplete` proxy endpoint with graceful fallback (#262)
- **NuGet gallery leak** — `SearchGalleryQueryService` root URLs (`azuresearch-{usnc,ussc}.nuget.org/`) now rewrite to NORA. Zero azuresearch URLs remain in service index
- **NuGet 429 during cache warming** — registry proxy routes no longer double-limited by `general_limiter` + `upload_limiter`. Removes 429 errors during `dotnet restore` with many packages while keeping auth rate limiting active
- **E2E test paths** — NuGet smoke tests used wrong paths (`/v3/flat/` → `/v3/flatcontainer/`, `/v3/search` → `/v3/query`)

### Added
- **NuGet search fallback** — local search from repo index when upstream is unavailable, download tracking for proxied packages (#261)
- **Env var naming guideline** — `CONTRIBUTING.md` documents `NORA_{SECTION}_{FIELD}` pattern with abbreviation convention (`NORA_CB_*`)
- 910 total tests (up from 909)

### Changed
- Docker base images switched to real RED OS and Astra Linux images (#260)
- NuGet autocomplete config: env var `NORA_NUGET_AUTOCOMPLETE`, config field `autocomplete`

## [0.8.1] - 2026-05-06

### Fixed
- **UI polish** — improved dashboard layout and proxy index reliability
- **Error logging** — better error messages for proxy failures (#259)

## [0.8.0] - 2026-05-02

### Added
- **Hash Pin Store** — content-addressable integrity verification for all stored artifacts, `put_if_absent()` semantics with NDJSON persistence (#229)
- **Trusted proxy support** — `NORA_AUTH_TRUSTED_PROXIES` accepts CIDR ranges for X-Forwarded-For extraction (#230)
- **Cache-Control headers** — proper caching directives for proxy registries: Docker, Maven, npm, Cargo, PyPI, Go, Pub, Raw (#230)
- **Auth rate limiting** — per-IP exponential backoff on failed authentication (429+Retry-After) (#229)
- **Docker publish_locks eviction** — automatic cleanup of stale upload locks (#230)
- **GOVERNANCE.md and ROADMAP.md** — project governance model and public roadmap (#228)
- **Version consistency gate** — `scripts/pre-commit-check.sh` validates Cargo.toml vs OpenAPI vs Cargo.lock versions, enforced in release pipeline (#224, #225)
- 908 total tests (up from 851)

### Fixed
- **Docker proxy timeout** — default timeout raised from 60s/120s to 300s, large image pulls no longer time out (#233)
- **Unicode path validation** — non-ASCII characters in Maven/Raw upload paths now return 400 instead of 500 (#234)
- **Docker /v2/ auth** — require authentication per Docker V2 spec (#220)
- **Curation bypass token timing** — constant-time comparison using `subtle` crate (#230)
- **S3 paginated listing** — storage size calculation now handles >1000 objects correctly (#230)
- **Docker temp file cleanup** — upload temp files are removed on failure (#230)
- **OpenAPI schema deduplication** — removed 8 duplicate type definitions (#227)
- **OpenAPI status codes** — documented 400/409/413/422/503 responses that API already returns (#235)

### Changed
- Mobile-responsive UI — dashboard grid, hidden table columns on small screens, Raw registry "Files" tab (#218)
- Startup metric renamed to `startup_duration_ms` with Cold Start display on dashboard (#218)
- Guardrails: semver-checks, Renovate config, pre-commit hooks, clippy deny rules (#225)
- cargo-deny-action bumped to v2.0.17 (#231)

### Security
- Rate limiting hardening for token endpoints (#229)
- Curation completeness checks for all registry formats (#230)
- Raw registry glob pattern validation (#230)

## [0.7.3] - 2026-05-01

### Fixed
- **Docker /v2/ auth flow** — endpoint now correctly returns 401 Unauthorized with WWW-Authenticate header when auth is enabled. Previously, Docker clients received 200 OK without authentication, causing `docker login` to appear successful while `docker pull`/`docker push` failed with "unauthorized" (#219)
- **Raw registry curation bypass** — raw was the only registry without `check_download()`, completely bypassing curation enforce mode. All 13 registries are now curated consistently
- **Timing side-channel on bypass token** — replaced string comparison with constant-time comparison (`subtle` crate) to prevent timing attacks
- **Maven glob matching** — `com.evil.**` pattern now correctly matches `com.evil:lib` (colon separator for Maven groupId:artifactId)
- **Mobile dashboard** — responsive layout with 3-column stats grid, compact padding, and word-wrap on small screens

### Added
- **Raw directory browser** — nested navigation with breadcrumbs, folder/file icons, directories-first sorting. Browse raw artifacts at any depth
- **Docker Hub images** — NORA is now published to Docker Hub as `getnora/nora` alongside GHCR
- **Docker-Distribution-API-Version header** — `/v2/` response now includes `registry/2.0` header per Docker Registry V2 spec
- **Startup time metric** — `startup_duration_ms` exposed on dashboard (cold start tracking)
- 857 tests (up from 851)

## [0.7.2] - 2026-04-28

### Added
- **Publish date extraction** — curation min-release-age filter now extracts real publish dates from cached metadata for npm, PyPI, Cargo, and Go registries (#207)
- **Per-registry curation overrides** — configure min_release_age per registry via TOML (`[curation.npm] min_release_age = "3d"`) or env (`NORA_CURATION_NPM_MIN_RELEASE_AGE`) (#205)
- `parse_iso8601_to_unix()` helper for ISO 8601 / RFC 3339 date parsing across registry formats

### Fixed
- Raw registry: UI now updates immediately after upload/delete — added missing `repo_index.invalidate("raw")` calls (#212)

### Verified
- Token RBAC: `last_used` tracking (deferred flush), auto-expire rejection, description field — all functional (#206)

## [0.7.1] - 2026-04-27

### Added
- **Min-release-age filter** — block packages younger than N days/hours/weeks (#132). Config: `min_release_age = "7d"`, env `NORA_CURATION_MIN_RELEASE_AGE`
- **Token RBAC** — read/write/admin roles per token, expiry badges in UI, expired tokens sorted to bottom (#124)
- **Dynamic stats footer** — demo builds show live binary size, VmRSS, registry count from /proc (replaces hardcoded values)
- 850 total tests (up from 821)

### Changed
- Token list UI: expired tokens show red badge, sorted to bottom with reduced opacity
- `format_expiry()` replaces `format_timestamp()` for token expiry display — correctly shows "in 28d" for future, "expired 3d ago" for past
- `#[non_exhaustive]` on `Role` enum for forward compatibility

## [0.7.0] - 2026-04-27

### Added
- **Declarative registry selection** — `[registries] enable = ["docker","npm"]` / `"all"` / `["all","-maven"]`, env `NORA_REGISTRIES_ENABLE`, 3-tier priority (env > TOML > legacy)
- **Curation layer** — policy engine for download filtering across all 13 registries (#184-#190)
  - Blocklist/allowlist rules with glob patterns and namespace isolation
  - Three modes: `off` (passthrough), `audit` (log only), `enforce` (block downloads)
  - Integrity verification via SHA256/SHA512 checksums
  - CVE blocking via blocklist rules (manual CVE entries)
  - CLI tools: `nora curation validate`, `nora curation explain`
- RubyGems proxy registry (`/gems/`) — compact index, gem/gemspec immutable caching, TTL-based index refresh (#141)
- Terraform proxy registry (`/terraform/`) — provider/module proxy with service discovery, download_url rewriting (#133)
- Ansible Galaxy proxy registry (`/ansible/`) — Galaxy v3 API, collection tarball immutable caching (#134)
- NuGet v3 proxy registry (`/nuget/`) — service index @id URL rewriting, .nupkg/.nuspec immutable caching (#140)
- Pub (Dart/Flutter) proxy registry (`/pub/`) — package metadata URL rewriting, SHA256-verified archive caching (#166, based on PR #191 by @mit-73)
- Conan V2 proxy registry (`/conan/`) — recipe/package caching with immutable revision-scoped storage, ConanCenter upstream (#142)
- Dynamic registry loading — only enabled registries mount routes, appear in UI sidebar and health endpoint
- Per-registry `enabled` flag in config (env: `NORA_DOCKER_ENABLED`, `NORA_MAVEN_ENABLED`, etc.)
- Shared `RegistryType` enum for type-safe cross-module registry identification
- UI: 13-registry sidebar with format-specific SVG icons, dashboard cards for all registries
- Short-SHA Docker tags in CI builds (#182, #192)

### Changed
- Copyright updated to "The NORA Authors"
- OpenAPI spec version synced with Cargo.toml

## [0.6.5] - 2026-04-23

### Fixed
- UI install commands now respect `NORA_PUBLIC_URL` for all registries — PyPI, npm, Go, Raw, Docker (#177)
- Docker `WWW-Authenticate` realm uses `NORA_PUBLIC_URL` instead of hardcoded "Nora" (#177)
- PyPI simple index generates absolute download URLs using `NORA_PUBLIC_URL` (#177)

## [0.6.4] - 2026-04-22

### Fixed
- S3 storage mode: removed Dockerfile ENV override that forced local mode regardless of config.toml (#173)
- Audit log and dashboard metrics: create parent directories before file open (fixes crash with readOnlyRootFilesystem)
- Security: update rustls-webpki to 0.103.13 (RUSTSEC-2026-0104)
## [0.6.3] - 2026-04-19

### Fixed
- GC and Retention schedulers now share a cleanup lock preventing concurrent `storage.delete()` races (#164)
- Publish lock race conditions: Maven lock guard was inside if-block (P0), Cargo lock key was per-version instead of per-crate (P1), Docker pull counter lacked lock (P2) (#160)
- Raw registry enforces immutability — overwrites return 409 Conflict instead of silently replacing files (#162)
- Retention `dry_run=true` validation warning added (symmetric with GC) (#162)
- Flaky test: `validate()` read env var directly, parallel tests broke each other (#160)
- `llms.txt` mirror CLI examples corrected: `--image` → `--images`, `--package` → `--packages`, pip/cargo/maven use `--lockfile` (#161)

### Changed
- OpenAPI spec expanded: npm publish, Cargo publish, PyPI upload, Cargo sparse index, Docker manifest delete endpoints documented (#161, #163)
- README env var table expanded from 10 to 24 variables with full descriptions (#163)
- README mirror subcommand examples added for all 6 formats (#163)
- Maven auth column corrected from "proxy-only" to full auth support (#163)
- Coherence CI pipeline added: version sync, env var coverage, registry list, dead code budget, license check (#156)
- Negative integration tests added for auth and validation (#156)
- Config validation warns on Docker proxy credentials in env var (#157)
- Config validation warns on relative paths with explicit config (#154)
- Maven env var overrides added, S3 default port fixed to 9000 (#153)
- Docker pull counter added with publish lock (#160)
- `lock-audit.sh` script and Makefile targets added (#160)
- 633 total tests (up from 588)

## [0.6.2] - 2026-04-17

### Fixed
- Upgrade Alpine 3.20 → 3.21, patching 18 CVEs (5 HIGH: OpenSSL, musl, zlib-ng)

### Changed
- ArtifactHub logo added to Helm chart metadata

## [0.6.1] - 2026-04-17

### Added
- Helm chart support — `helm repo add nora https://getnora-io.github.io/helm-charts`

### Changed
- README updated for v0.6.0

## [0.6.0] - 2026-04-17

### Added
- **Maven registry** — immutable releases with publish mutex, checksum generation (MD5, SHA-1, SHA-256, SHA-512), `maven-metadata.xml` auto-generation
- **Retention policies** — `keep_last`, `older_than_days`, `exclude` patterns per registry; `retention-plan` (dry-run) and `retention-apply --yes` (safe-by-default)
- **Background retention scheduler** — `retention.enabled = true` with configurable interval, single-flight lock prevents overlapping runs
- **Retention Prometheus metrics** — `nora_retention_versions_deleted_total`, `nora_retention_bytes_freed_total`, `nora_retention_duration_seconds`, `nora_retention_last_run_timestamp`
- **GC expanded to all registries** — Go incomplete version detection (missing `.info` or `.zip`), Cargo index/crate cross-check, Maven/npm/PyPI checksum orphans, Docker blob orphans
- **GC/Retention visibility** — reports uncovered registries with file counts after each run
- **Go retention collector** — `keep_last` for Go modules, parsing `module/@v/version.{info,mod,zip}`
- **Audit log** — one entry per retention run with keys/bytes/duration
- 588 total tests (up from 577)

### Changed
- GC now requires `--apply` flag to delete (dry-run by default)
- Retention requires `--yes` to apply (plan-only by default)
- Binary size reduced from 60MB to 21MB (stripped debug symbols in release profile)
- `RetentionConfig` expanded with `enabled`, `interval` fields and env var overrides (`NORA_RETENTION_ENABLED`, `NORA_RETENTION_INTERVAL`)

### Fixed
- `md-5` crate aligned to `0.11` (compatible with `digest 0.11`), replacing `md5 0.7` which lacked `Digest` trait
- Clippy warnings cleaned up across all modules
- `dead_code` warning on `ArtifactMeta` suppressed
- Token sorting uses `sort_by_key` for stability

## [0.5.0] - 2026-04-07

### Added
- **Cargo sparse index (RFC 2789)** — cargo can now use NORA as a proper registry with `sparse+http://` protocol, including `config.json`, prefix-based index lookup, and `cargo publish` wire format support
- **Cargo publish** — full publish flow with wire format parsing, version immutability (409 Conflict), SHA-256 checksums in sparse index, and proper `warnings` response format
- **PyPI twine upload** — `twine upload` via multipart/form-data with SHA-256 verification, filename validation, and version immutability
- **PEP 691 JSON API** — content negotiation via `Accept: application/vnd.pypi.simple.v1+json` for package index and version listing, with hash digests in responses
- 577 total tests (up from 504), including 25 new Cargo tests and 18 new PyPI tests

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- Cargo dependency field mapping: `version_req` correctly renamed to `req` and `explicit_name_in_toml` to `package` in sparse index entries, matching Cargo registry specification
- Cargo crate names normalized to lowercase across all endpoints (publish, download, metadata, sparse index) for consistent storage keys
- Cargo publish write ordering: index written before .crate tarball to prevent orphaned files on partial failure
- Cargo conflict errors now return Cargo-compatible JSON format (`{"errors": [{"detail": "..."}]}`)
- PyPI hash fragments preserved when rewriting upstream links (PEP 503 compliance)
- Redundant path traversal checks removed from crate name validation (charset already excludes unsafe characters)

### Changed
- Cargo sparse index and config.json responses include `Cache-Control: public, max-age=300`
- Cargo .crate downloads include `Cache-Control: public, max-age=31536000, immutable` and `Content-Type: application/x-tar`
- axum upgraded with `multipart` feature for PyPI upload support


## [0.4.0] - 2026-04-05

### Added
- **Docker image mirroring** — nora mirror docker fetches manifests and blobs from upstream registries (Docker Hub, ghcr.io, etc.) and pushes into NORA (#41)
- **yarn.lock support** — nora mirror yarn parses v1 format with scoped packages and dedup (#44)
- **--json output for mirror** — nora mirror npm --json outputs structured JSON for CI/CD pipelines (#43)
- **Storage size in /health** — total_size_bytes field in health endpoint response (#42)
- 499 total tests (up from 466), 61.5% code coverage (up from 43%)

### Changed
- fetch_blob_from_upstream and fetch_manifest_from_upstream are now pub for reuse in mirror module

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- tarpaulin exclude-files paths corrected to workspace-relative (coverage jumped from 29% to 61%) (#92)
- Env var naming unified across all registries (#39, #90)

## [0.3.1] - 2026-04-05

### Added
- **Token verification cache** — in-memory with 5min TTL, eliminates repeated Argon2id on every request
- **Property-based tests** (proptest) for Docker/OCI manifest parsers (#84)
- 466 total tests, 43% code coverage (up from 22%) (#87)
- MSRV declared in Cargo.toml (#84)

### Changed
- Upload sessions moved from global static to AppState
- Blocking I/O replaced with async in hot paths
- Production docker-compose includes Caddy reverse proxy
- clippy.toml added for consistent lint rules

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- Proxy request deduplication — concurrent requests coalesced (#83)
- Multi-registry GC now handles all 7 registry types (#83)
- TOCTOU race condition in credential validation (#83)
- Config validation at startup — fail fast with clear errors (#73)
- Raw registry in dashboard sidebar, footer stats updated (#64)
- tarpaulin.toml config format (#88)

### Security
- sha2 0.10→0.11, hmac 0.12→0.13 (#75)
- Credential hygiene — cleared from memory after use (#83)
- cosign-installer 3.8.0→4.1.1 (#71)

### Documentation
- Development Setup in CONTRIBUTING.md (#76)
- Roadmap consolidated into README (#65, #66)
- Helm OCI docs and logging env vars documented

## [0.3.0] - 2026-03-21

### Added
- **Go module proxy** — full GOPROXY protocol support (list, info, mod, zip, latest) (#59)
- **Upstream proxy retry** with configurable timeout and backoff (#56)
- **Maven proxy-only mode** — proxy Maven artifacts without local storage (#56)
- **Anonymous read mode** docs — Go proxy section in README (#62)
- Integration tests: Docker push/pull, npm install, upstream timeout (#57)
- Go proxy and Raw registry integration tests in smoke suite (#72)
- Config validation at startup — clear errors instead of runtime panics
- Dockerfile HEALTHCHECK for standalone deployments (#72)
- rust-toolchain.toml for reproducible builds (#72)

### Changed
- **Token hashing migrated from SHA-256 to Argon2id** — existing tokens auto-migrate on first use (#55)
- UI: Raw registry in sidebar, footer stats updated (32MB, 7 registries) (#64)
- README restructured: roadmap in README, removed stale ROADMAP.md (#65, #66)

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- Remove all unwrap() from production code — proper error handling throughout (#72)
- Add `#![forbid(unsafe_code)]` — no unsafe code allowed at crate level (#72)
- Add input validation to Cargo registry endpoints (#72)
- Improve expect() messages with descriptive context (#72)
- Remove 7 unnecessary clone() calls (#72)
- Restore .gitleaks.toml lost during merge (#58)
- Update SECURITY.md — add 0.3.x to supported versions (#72)

### Security
- Update rustls-webpki 0.103.9 → 0.103.10 (RUSTSEC-2026-0049)
- Argon2id token hashing replaces SHA-256 (#55)
- `#![forbid(unsafe_code)]` enforced (#72)
- Zero unwrap() in production code (#72)

## [0.2.35] - 2026-03-20

### Added
- **Anonymous read mode** (`NORA_AUTH_ANONYMOUS_READ=true`): allow pull/download without credentials while requiring auth for push. Use case: public demo registries, read-only mirrors.

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- Pin slsa-github-generator and codeql-action by SHA instead of tag
- Replace anonymous tuple with named struct in activity grouping (readability)
- Replace unwrap() with if-let pattern in activity grouping (safety)
- Add warning message on SLSA attestation failure instead of silent suppression

## [0.2.34] - 2026-03-20

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- **UI**: Group consecutive identical activity entries — repeated cache hits show as "artifact (x4)" instead of 4 identical rows
- **UI**: Fix table cell padding in Mount Points and Activity tables — th/td alignment now consistent
- **Security**: Update tar crate 0.4.44 → 0.4.45 (CVE-2026-33055 PAX size header bypass, CVE-2026-33056 symlink chmod traversal)

### Added
- 82 new unit tests across 7 modules (activity_log, audit, config, dashboard_metrics, error, metrics, repo_index)
- Test coverage badge in README (12.55% → 21.56%)
- Dashboard GIF (EN/RU crossfade) in README
- 7 missing environment variables added to docs (NORA_PUBLIC_URL, S3 credentials, NPM_METADATA_TTL, Raw config)

### Changed
- README restructured: tagline + docker run + GIF first, badges moved to Security section
- Remove hardcoded OpenSSF Scorecard version from README


## [0.2.33] - 2026-03-19

### Security
- Verify blob digest (SHA256) on upload — reject mismatches with DIGEST_INVALID error
- Reject sha512 digests (only sha256 supported for blob uploads)
- Add upload session limits: max 100 concurrent, 2GB per session, 30min TTL (configurable via NORA_MAX_UPLOAD_SESSIONS, NORA_MAX_UPLOAD_SESSION_SIZE_MB)
- Bind upload sessions to repository name (prevent session fixation attacks)
- Add security headers: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
- Run containers as non-root user (USER nora) in all Dockerfiles

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- Filter .meta.json from Docker tag list (fixes ArgoCD Image Updater tag recursion)
- Fix catalog endpoint to show namespaced images correctly (library/alpine instead of library)

### Added
- CodeQL workflow for SAST analysis
- SLSA provenance attestation for release artifacts

### Changed
- Configurable upload session size for ML models via NORA_MAX_UPLOAD_SESSION_SIZE_MB (default 2048 MB)

## [0.2.32] - 2026-03-18

### Fixed / Исправлено
- **Docker dashboard**: Namespaced images (library/alpine, grafana/grafana) now visible in UI — index builder finds manifests by position, not fixed index
- **Docker proxy**: Auto-prepend `library/` for single-segment official Hub images (nginx, alpine, node) — no need to explicitly use library/ prefix
- **CI**: Fixed cargo-deny license checks (NCSA for libfuzzer-sys, MIT for fuzz crate, unused-allowed-license config)
- **Docker dashboard**: Namespaced-образы (library/alpine, grafana/grafana) теперь отображаются в UI
- **Docker proxy**: Автоподстановка `library/` для официальных образов Docker Hub (nginx, alpine, node) — больше не нужно указывать library/ вручную
- **CI**: Исправлены проверки лицензий cargo-deny


## [0.2.31] - 2026-03-16

### Added / Добавлено
- **npm URL rewriting**: Tarball URLs in proxied metadata now rewritten to point to NORA (previously tarballs bypassed NORA and downloaded directly from npmjs.org)
- **npm scoped packages**: Full support for `@scope/package` in proxy handler and repository index
- **npm publish**: `PUT /npm/{package}` accepts standard npm publish payload with base64-encoded tarballs
- **npm metadata TTL**: Configurable cache TTL (`NORA_NPM_METADATA_TTL`, default 300s) with stale-while-revalidate fallback
- **Immutable cache**: SHA256 integrity verification on cached npm tarballs — detects tampering on cache hit
- **npm URL rewriting**: Tarball URL в проксированных метаданных теперь переписываются на NORA (ранее тарболы шли напрямую из npmjs.org)
- **npm scoped packages**: Полная поддержка `@scope/package` в прокси-хендлере и индексе репозитория
- **npm publish**: `PUT /npm/{package}` принимает стандартный npm publish payload с base64-тарболами
- **npm metadata TTL**: Настраиваемый TTL кеша (`NORA_NPM_METADATA_TTL`, default 300s) с stale-while-revalidate
- **Immutable cache**: SHA256 проверка целостности npm-тарболов — обнаружение подмены при отдаче из кеша

### Security / Безопасность
- **Path traversal protection**: Attachment filename validation in npm publish (rejects `../`, `/`, `\`)
- **Package name mismatch**: npm publish rejects payloads where URL path doesn't match `name` field (anti-spoofing)
- **Version immutability**: npm publish returns 409 Conflict on duplicate version
- **Защита от path traversal**: Валидация имён файлов в npm publish (отклоняет `../`, `/`, `\`)
- **Проверка имени пакета**: npm publish отклоняет payload если имя в URL не совпадает с полем `name` (anti-spoofing)
- **Иммутабельность версий**: npm publish возвращает 409 Conflict при попытке перезаписать версию

### Fixed / Исправлено
- **npm proxy_auth**: `proxy_auth` field was configured but not wired into `fetch_from_proxy` — now sends Basic Auth header to upstream
- **npm proxy_auth**: Поле `proxy_auth` было в конфиге, но не передавалось в `fetch_from_proxy` — теперь отправляет Basic Auth в upstream


---

## [0.2.30] - 2026-03-16

### Fixed / Исправлено
- **Dashboard**: Docker upstream now shown in mount points table (was null)
- **Dashboard**: Docker namespaced repositories (library/alpine, grafana/grafana) now visible in UI
- **Dashboard**: npm proxy-cached packages now appear in package list
- **Dashboard**: Отображение Docker upstream в таблице точек монтирования (было null)
- **Dashboard**: Namespaced Docker-репозитории (library/alpine, grafana/grafana) теперь видны в UI
- **Dashboard**: npm-пакеты из прокси-кеша теперь отображаются в списке пакетов

## [0.2.29] - 2026-03-15

### Added / Добавлено
- **Upstream Authentication**: All registry proxies now support Basic Auth credentials for private upstream registries
- **Аутентификация upstream**: Все прокси реестров теперь поддерживают Basic Auth для приватных upstream-реестров
  - Docker: `NORA_DOCKER_UPSTREAMS="https://registry.corp.com|user:pass"`
  - Maven: `NORA_MAVEN_PROXIES="https://nexus.corp.com/maven2|user:pass"`
  - npm: `NORA_NPM_PROXY_AUTH="user:pass"`
  - PyPI: `NORA_PYPI_PROXY_AUTH="user:pass"`
- **Plaintext credential warning**: NORA logs a warning at startup if credentials are stored in config.toml instead of env vars
- **Предупреждение о plaintext credentials**: NORA логирует предупреждение при старте, если credentials хранятся в config.toml вместо переменных окружения

### Changed / Изменено
- Extracted `basic_auth_header()` helper for consistent auth across all protocols
- Вынесен хелпер `basic_auth_header()` для единообразной авторизации всех протоколов

### Removed / Удалено
- Removed unused `DockerAuth::fetch_with_auth()` method (dead code cleanup)
- Удалён неиспользуемый метод `DockerAuth::fetch_with_auth()` (очистка мёртвого кода)
## [0.2.28] - 2026-03-13

### Fixed / Исправлено
- **docker-compose.yml**: Fixed image reference from `getnora/nora:latest` to `ghcr.io/getnora-io/nora:latest`
- **docker-compose.yml**: Исправлена ссылка на образ с `getnora/nora:latest` на `ghcr.io/getnora-io/nora:latest`

### Documentation / Документация
- **Authentication Guide**: Added complete auth setup guide in README — htpasswd, API tokens, RBAC roles, curl examples
- **Руководство по аутентификации**: Добавлено полное руководство по настройке auth в README — htpasswd, API-токены, RBAC-роли, примеры curl
- **FSTEC builds**: Documented `Dockerfile.astra` and `Dockerfile.redos` purpose in README
- **Сборки ФСТЭК**: Документировано назначение `Dockerfile.astra` и `Dockerfile.redos` в README
- **TLS / HTTPS**: Added reverse proxy setup guide (Caddy, Nginx) and `insecure-registries` Docker config for internal deployments
- **TLS / HTTPS**: Добавлено руководство по настройке reverse proxy (Caddy, Nginx) и конфигурация `insecure-registries` Docker для внутренних инсталляций

### Removed / Удалено
- Removed stale `CHANGELOG.md.bak` from repository
- Удалён устаревший `CHANGELOG.md.bak` из репозитория
## [0.2.27] - 2026-03-03

### Added / Добавлено
- **Configurable body limit**: `NORA_BODY_LIMIT_MB` env var (default: `2048` = 2GB) — replaces hardcoded 100MB limit that caused `413 Payload Too Large` on large Docker image push
- **Настраиваемый лимит тела запроса**: переменная `NORA_BODY_LIMIT_MB` (по умолчанию: `2048` = 2GB) — заменяет захардкоженный лимит 100MB, вызывавший `413 Payload Too Large` при push больших Docker-образов
- **Docker Delete API**: `DELETE /v2/{name}/manifests/{reference}` and `DELETE /v2/{name}/blobs/{digest}` per Docker Registry V2 spec (returns 202 Accepted)
- **Docker Delete API**: `DELETE /v2/{name}/manifests/{reference}` и `DELETE /v2/{name}/blobs/{digest}` по спецификации Docker Registry V2 (возвращает 202 Accepted)
- Namespace-qualified DELETE variants (`/v2/{ns}/{name}/...`)
- Audit log integration for delete operations

### Fixed / Исправлено
- Docker push of images >100MB no longer fails with 413 error
- Push Docker-образов >100MB больше не падает с ошибкой 413
## [0.2.26] - 2026-03-03

### Added / Добавлено
- **Helm OCI support**: `helm push` / `helm pull` now works out of the box via OCI protocol
- **Поддержка Helm OCI**: `helm push` / `helm pull` теперь работают из коробки через OCI протокол
- **RBAC**: Token-based role system with three roles — `read`, `write`, `admin` (default: `read`)
- **RBAC**: Ролевая система на основе токенов — `read`, `write`, `admin` (по умолчанию: `read`)
- **Audit log**: Persistent append-only JSONL audit trail for all registry operations (`{storage}/audit.jsonl`)
- **Аудит**: Персистентный append-only JSONL лог всех операций реестра (`{storage}/audit.jsonl`)
- **GC command**: `nora gc --dry-run` — garbage collection for orphaned blobs (mark-and-sweep)
- **Команда GC**: `nora gc --dry-run` — сборка мусора для осиротевших блобов (mark-and-sweep)

### Fixed / Исправлено
- **Helm OCI pull**: Fixed OCI manifest media type detection — manifests with non-Docker `config.mediaType` now correctly return `application/vnd.oci.image.manifest.v1+json`
- **Helm OCI pull**: Исправлено определение media type OCI манифестов — манифесты с не-Docker `config.mediaType` теперь корректно возвращают `application/vnd.oci.image.manifest.v1+json`
- **Docker-Content-Digest**: Added missing header in blob upload response (required by Helm OCI client)
- **Docker-Content-Digest**: Добавлен отсутствующий заголовок в ответе на загрузку blob (требуется клиентом Helm OCI)

### Security / Безопасность
- Read-only tokens (`role: read`) are now blocked from PUT/POST/DELETE/PATCH operations with HTTP 403
- Токены только для чтения (`role: read`) теперь блокируются при PUT/POST/DELETE/PATCH с HTTP 403
## [0.2.25] - 2026-03-03

### Fixed / Исправлено
- **Rate limiter fix**: Added `NORA_RATE_LIMIT_ENABLED` env var (default: `true`) to disable rate limiting on internal deployments
- **Исправление rate limiter**: Добавлена переменная `NORA_RATE_LIMIT_ENABLED` (по умолчанию: `true`) для отключения rate limiting на внутренних инсталляциях
- **SmartIpKeyExtractor**: Upload and general routes now use `SmartIpKeyExtractor` (reads `X-Forwarded-For`) instead of `PeerIpKeyExtractor` — fixes 429 errors behind reverse proxy / Docker bridge
- **SmartIpKeyExtractor**: Маршруты upload и general теперь используют `SmartIpKeyExtractor` (читает `X-Forwarded-For`) вместо `PeerIpKeyExtractor` — устраняет ошибки 429 за reverse proxy / Docker bridge

### Dependencies / Зависимости
- `clap` 4.5.56 → 4.5.60
- `uuid` 1.20.0 → 1.21.0
- `tempfile` 3.24.0 → 3.26.0
- `bcrypt` 0.17.1 → 0.18.0
- `indicatif` 0.17.11 → 0.18.4

### CI/CD
- `actions/checkout` 4 → 6
- `actions/upload-artifact` 4 → 7
- `softprops/action-gh-release` 1 → 2
- `aquasecurity/trivy-action` 0.30.0 → 0.34.2
- `docker/build-push-action` 5 → 6
- Move scan/release to self-hosted runner with NORA cache
- Сканирование/релиз перенесены на self-hosted runner с кэшем через NORA
## [0.2.24] - 2026-02-24

### Added / Добавлено
- `install.sh` installer script live at <https://getnora.io/install.sh> — `curl -fsSL https://getnora.io/install.sh | sh`
- Скрипт установки `install.sh` доступен на <https://getnora.io/install.sh>

### CI/CD
- Restore Astra Linux SE Docker image build, Trivy scan, and release artifact (`-astra` tag)
- Восстановлена сборка Docker-образа для Astra Linux SE, сканирование Trivy и артефакт релиза (тег `-astra`)
## [0.2.23] - 2026-02-24

### Added / Добавлено
- Binary (`nora`) + SHA-256 checksum attached to every GitHub Release
- Бинарник (`nora`) и SHA-256 контрольная сумма прикреплены к каждому релизу GitHub

### Fixed / Исправлено
- Security: bump `prometheus` 0.13 → 0.14 (CVE-2025-53605) and `bytes` 1.11.0 → 1.11.1 (CVE-2026-25541)
- Безопасность: обновлены `prometheus` 0.13 → 0.14 (CVE-2025-53605) и `bytes` 1.11.0 → 1.11.1 (CVE-2026-25541)

### CI/CD
- Add Dependabot for automated dependency updates / Добавлен Dependabot для автоматического обновления зависимостей
- Pin `aquasecurity/trivy-action` to `0.30.0`, bump to `0.34.1`; scan gate blocks release on HIGH/CRITICAL CVE
- Закреплён `trivy-action@0.30.0`, обновлён до `0.34.1`; сканирование блокирует релиз при HIGH/CRITICAL CVE
- Upgrade `codeql-action` v3 → v4 / Обновлён `codeql-action` v3 → v4
- Fix `deny.toml` deprecated keys (`copyleft`, `unlicensed` removed in `cargo-deny`) / Исправлены устаревшие ключи в `deny.toml`
- Fix binary path in Docker image (`/usr/local/bin/nora`) / Исправлен путь бинарника в Docker-образе
- Pin build job to `nora` runner label / Джоб сборки закреплён за runner'ом с меткой `nora`
- Allow `CDLA-Permissive-2.0` license (`webpki-roots`) / Разрешена лицензия `CDLA-Permissive-2.0`
- Ignore `RUSTSEC-2025-0119` (unmaintained transitive dep `number_prefix` via `indicatif`)

### Dependencies / Зависимости
- `chrono` 0.4.43 → 0.4.44
- `quick-xml` 0.31.0 → 0.39.2
- `toml` 0.8.23 → 1.0.3+spec-1.1.0
- `flate2` 1.1.8 → 1.1.9
- `softprops/action-gh-release` 1 → 2
- `actions/checkout` 4 → 6
- `docker/build-push-action` 5 → 6

### Documentation / Документация
- Replace text title with SVG logo; `O` styled in blue-600 / Заголовок заменён SVG-логотипом; буква `O` стилизована в blue-600
## [0.2.22] - 2026-02-24

### Changed / Изменено
- First stable release with Docker images published to container registry
- Первый стабильный релиз с Docker-образами, опубликованными в container registry
## [0.2.21] - 2026-02-24

### CI/CD
- Consolidate all Docker builds into a single job to fix runner network issues / Все Docker-сборки объединены в один job для устранения сетевых проблем runner'а
- Build musl static binary for maximum portability / Сборка musl-бинарника для максимальной переносимости
- Add security scanning (Trivy) + SBOM generation to release pipeline / Добавлено сканирование безопасности (Trivy) и генерация SBOM в pipeline релиза
- Add Cargo cache to speed up builds / Добавлен кэш Cargo для ускорения сборок
- Replace `gitleaks` GitHub Action with CLI (no license requirement) / `gitleaks` Action заменён CLI-вызовом (лицензия не требуется)
- Use GitHub-runner's own Rust toolchain (avoid path conflicts) / Используется Rust toolchain самого GitHub-runner'а
- Use shared runner filesystem instead of artifact API (avoids network upload latency) / Общая файловая система runner'а вместо artifact API
- Remove Astra Linux build temporarily / Сборка для Astra Linux временно удалена
## [0.2.20] - 2026-02-23

### Added / Добавлено
- Parallel CI builds for Astra Linux and RedOS / Параллельная сборка в CI для Astra Linux и RedOS

### Changed / Изменено
- Use `FROM scratch` base image for Astra Linux and RedOS Docker builds / Базовый образ `FROM scratch` для Docker-сборок Astra Linux и RedOS
- Shared `reqwest::Client` across all registry handlers / Общий `reqwest::Client` для всех registry-обработчиков

### Fixed / Исправлено
- Auth: replace `starts_with` with explicit `matches!` for token path checks / Аутентификация: `starts_with` заменён явной проверкой `matches!` для путей с токенами
- Remove unnecessary QEMU step for amd64-only builds / Удалён лишний шаг QEMU для amd64-сборок
## [0.2.19] - 2026-01-31

### Added / Добавлено
- Pre-commit hook to prevent accidental commits of sensitive files / Pre-commit хук для защиты от случайного коммита чувствительных файлов
- README badges: build status, version, license / Бейджи в README: статус сборки, версия, лицензия

### Performance / Производительность
- In-memory repository index with pagination for faster dashboard load / Индекс репозитория в памяти с пагинацией для ускорения загрузки дашборда

### Fixed / Исправлено
- Use `div_ceil` instead of manual ceiling division / Использован `div_ceil` вместо ручной реализации деления с округлением вверх
## [0.2.18] - 2026-01-31

### Changed
- Logo styling refinements
## [0.2.17] - 2026-01-31

### Added
- Copyright headers to all source files (Volkov Pavel | DevITWay)
- SPDX-License-Identifier: MIT in all .rs files
## [0.2.16] - 2026-01-31

### Changed
- N○RA branding: stylized O logo across dashboard
- Fixed O letter alignment in logo
## [0.2.15] - 2026-01-31

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- Code formatting (cargo fmt)
## [0.2.14] - 2026-01-31

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- Docker dashboard now shows actual image size from manifest layers (config + layers sum)
- Previously showed only manifest file size (~500 B instead of actual image size)
## [0.2.13] - 2026-01-31

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- npm dashboard now shows correct version count and package sizes
- Parses metadata.json for versions, dist.unpackedSize, and time.modified
- Previously showed 0 versions / 0 B for all packages
## [0.2.12] - 2026-01-30

### Added

#### Configurable Rate Limiting
- Rate limits now configurable via `config.toml` and environment variables
- New config section `[rate_limit]` with parameters: `auth_rps`, `auth_burst`, `upload_rps`, `upload_burst`, `general_rps`, `general_burst`
- Environment variables: `NORA_RATE_LIMIT_{AUTH|UPLOAD|GENERAL}_{RPS|BURST}`

#### Secrets Provider Architecture
- Trait-based secrets management (`SecretsProvider` trait)
- ENV provider as default (12-Factor App pattern)
- Protected secrets with `zeroize` (memory zeroed on drop)
- Redacted Debug impl prevents secret leakage in logs
- New config section `[secrets]` with `provider` and `clear_env` options

#### Docker Image Metadata
- Support for image metadata retrieval

#### Documentation
- Bilingual onboarding guide (EN/RU)
## [0.2.11] - 2026-01-26

### Added
- Internationalization (i18n) support
- PyPI registry proxy
- UI improvements
## [0.2.10] - 2026-01-26

### Changed
- Dark theme applied to all UI pages
## [0.2.9] - 2026-01-26

### Changed
- Version bump release
## [0.2.8] - 2026-01-26

### Added
- Dashboard endpoint added to OpenAPI documentation
## [0.2.7] - 2026-01-26

### Added
- Dynamic version display in UI sidebar
## [0.2.6] - 2026-01-26

### Added

#### Dashboard Metrics
- Global stats panel: downloads, uploads, artifacts, cache hit rate, storage
- Extended registry cards with artifact count, size, counters
- Activity log (last 20 events)

#### UI
- Dark theme (bg: #0f172a, cards: #1e293b)
## [0.2.5] - 2026-01-26

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- Docker push/pull: added PATCH endpoint for chunked uploads
## [0.2.4] - 2026-01-26

### Fixed
- Go and Raw registries missing from Prometheus metrics (`detect_registry` labeled both as "other") (PR #97, @TickTockBent)
- Go and Raw registries missing from `/health` endpoint `registries` object (PR #97, @TickTockBent)
- Garbage collection scoped to Docker-only blobs — prevents GC from deleting non-Docker registry data (PR #109, @TickTockBent)
- Correct `zeroize` annotation placement and avoid secret cloning in `protected.rs` (PR #108, @TickTockBent)
- Rate limiting: health/metrics endpoints now exempt
- Increased upload rate limits for Docker parallel requests
## [0.2.0] - 2026-01-25

### Added

#### UI: SVG Brand Icons
- Replaced emoji icons with proper SVG brand icons (Simple Icons style)
- Docker, Maven, npm, Cargo, PyPI icons now render as scalable vector graphics
- Consistent icon styling across dashboard, sidebar, and detail pages

#### Testing Infrastructure
- Unit tests for LocalStorage (8 tests): put/get, list, stat, health_check
- Unit tests for S3Storage with wiremock HTTP mocking (11 tests)
- Integration tests for auth/htpasswd (7 tests)
- Token lifecycle tests (11 tests)
- Validation tests (21 tests)
- **Total: 75 tests passing**

#### Security: Input Validation (`validation.rs`)
- Path traversal protection: rejects `../`, `..\\`, null bytes, absolute paths
- Docker image name validation per OCI distribution spec
- Content digest validation (`sha256:[64 hex]`, `sha512:[128 hex]`)
- Docker tag/reference validation
- Storage key length limits (max 1024 chars)

#### Security: Rate Limiting (`rate_limit.rs`)
- Auth endpoints: 1 req/sec, burst 5 (brute-force protection)
- Upload endpoints: 10 req/sec, burst 20
- General endpoints: 100 req/sec, burst 200
- Uses `tower_governor` 0.8 with `PeerIpKeyExtractor`

#### Observability: Request ID Tracking (`request_id.rs`)
- `X-Request-ID` header added to all responses
- Accepts upstream request ID or generates UUID v4
- Tracing spans include request_id for log correlation

#### CLI: Migrate Command (`migrate.rs`)
- `nora migrate --from local --to s3` - migrate between storage backends
- `--dry-run` flag for preview without copying
- Progress bar with indicatif
- Skips existing files in destination
- Summary statistics (migrated, skipped, failed, bytes)

#### Error Handling (`error.rs`)
- `AppError` enum with `IntoResponse` for Axum
- Automatic conversion from `StorageError` and `ValidationError`
- JSON error responses with request_id support

### Changed
- `StorageError` now uses `thiserror` derive macro
- `TokenError` now uses `thiserror` derive macro
- Storage wrapper validates keys before delegating to backend
- Docker registry handlers validate name, digest, reference inputs
- Body size limit set to 100MB default via `DefaultBodyLimit`

### Dependencies Added
- `thiserror = "2"` - typed error handling
- `tower_governor = "0.8"` - rate limiting
- `governor = "0.10"` - rate limiting backend
- `tempfile = "3"` (dev) - temporary directories for tests
- `wiremock = "0.6"` (dev) - HTTP mocking for S3 tests

### Files Added
- `src/validation.rs` - input validation module
- `src/migrate.rs` - storage migration module
- `src/error.rs` - application error types
- `src/request_id.rs` - request ID middleware
- `src/rate_limit.rs` - rate limiting configuration
## [0.1.0] - 2026-01-24

### Added
- Multi-protocol support: Docker Registry v2, Maven, npm, Cargo, PyPI
- Web UI dashboard
- Swagger UI (`/api-docs`)
- Storage backends: Local filesystem, S3-compatible
- Smart proxy/cache for Maven and npm
- Health checks (`/health`, `/ready`)
- Basic authentication (htpasswd with bcrypt)
- API tokens (revocable, per-user)
- Prometheus metrics (`/metrics`)
- JSON structured logging
- Environment variable configuration
- Graceful shutdown (SIGTERM/SIGINT)
- Backup/restore commands
