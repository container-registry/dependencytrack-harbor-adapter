# Integrating dependencytrack-harbor-adapter with Harbor

The adapter implements the Harbor Pluggable Scanner Adapter API v1. For each scan
it runs [syft](https://github.com/anchore/syft), returns an SPDX 2.3 SBOM to
Harbor and uploads a CycloneDX 1.6 SBOM to Dependency-Track.

## Limits to know before you start

**One scanner per project.** Harbor uses one scanner for each project. If you
choose this adapter for a project, it replaces Trivy there:

- Vulnerabilities show as "Not Scanned". They come back when you switch the
  project to Trivy again.
- Scan on push runs no vulnerability scan. SBOM on push works.
- A vulnerability scan started by hand fails with HTTP 500 in Harbor. The adapter
  has only the `sbom` capability and answers a vulnerability request with 422.

**Nothing comes back from Dependency-Track.** The adapter sends SBOMs one way.
Harbor shows no findings, no policy result and no link from Dependency-Track.

**A scan can lose data.**

- A failed upload is not tried again later. By default the Harbor scan is still
  green, and only the adapter log and a metric show the failure. The next scan of
  the image uploads again.
- Harbor deletes the old SBOM of an image before it starts a new SBOM scan. If the
  new scan fails, the image has no SBOM.
- If the adapter is killed during a scan and starts again within seconds, the scan
  is not run again. Harbor keeps showing Running until the job record expires
  (`SCANNER_STORE_REDIS_SCAN_JOB_TTL`, 1 hour by default). You can stop the scan in
  Harbor and start a new one.

## What the adapter tells Harbor

`GET /api/v1/metadata` reports:

- Scanner name `Dependency-Track`. The scanner version is the syft version, which
  the adapter reads from `syft version` at startup.
- One capability, `sbom`.
- Consumes `application/vnd.docker.distribution.manifest.v2+json` and
  `application/vnd.oci.image.manifest.v1+json`. Image indexes are not in the list,
  so Harbor sends one scan per platform image.
- Produces `application/vnd.security.sbom.report+json; version=1.0` with
  `sbom_media_types: ["application/spdx+json"]`.
- `harbor.scanner-adapter/registry-authorization-type: Basic`. The adapter accepts
  Basic credentials or none for the registry, and rejects anything else with 422.
- The adapter version in `org.label-schema.version`, and the Dependency-Track URL
  in `env.SCANNER_DTRACK_URL`. The Dependency-Track key is not reported.

## Prepare Dependency-Track

1. Create a team with the permissions `BOM_UPLOAD` and `PROJECT_CREATION_UPLOAD`,
   and create an API key for it. With `BOM_UPLOAD` alone the adapter starts, but
   uploads for new repositories fail with 401.
2. Set `SCANNER_DTRACK_URL` to the root of the API server and
   `SCANNER_DTRACK_API_KEY` to the key. Set both or neither. With neither, the
   adapter only returns SBOMs to Harbor.
3. To see repositories grouped by Harbor project, create a project in
   Dependency-Track with the name of the Harbor project and no version. The adapter
   never creates this parent.

If the parent does not exist:

- Dependency-Track 5.2.3: the upload is sent again without the parent and lands at
  the top level. It stays there when you create the parent later.
- Dependency-Track 4.14.8: the upload of a new repository fails. Create the parent
  first, or set `SCANNER_DTRACK_NEST_UNDER_HARBOR_PROJECT=false`.

The adapter checks the URL and the key once at startup. If Dependency-Track is down
or rejects the key, the adapter exits, so run it with a restart policy.

In Dependency-Track the project name is the Harbor repository and the version is
the image digest. Harbor sends no tag. An image for two platforms gives two
versions, and nothing in them names the platform. Versions stay in
Dependency-Track when the image is deleted in Harbor.

A compose example with Dependency-Track is in
[examples/dependency-track](../examples/dependency-track/README.md).

## Register the adapter

```sh
curl -sSf -X POST "https://<harbor-host>/api/v2.0/scanners" \
  -H "Content-Type: application/json" \
  -u "<admin-user>:<admin-password>" \
  -d '{
    "name": "Dependency-Track",
    "description": "SBOM to Dependency-Track",
    "url": "http://dependencytrack-adapter:8080",
    "auth": "APIKey",
    "access_credential": "<value of SCANNER_API_AUTH_API_KEY>",
    "use_internal_addr": true,
    "disabled": false
  }'
```

- `url` is the address at which Harbor reaches the adapter, for example the compose
  service name or the Kubernetes Service name.
- `auth` must be exactly `APIKey`. Harbor then sends `access_credential` in the
  `X-ScannerAdapter-API-Key` header, which is the only header the adapter checks.
  `Basic` and `Bearer` do not work here. Set `SCANNER_API_AUTH_API_KEY` on the
  adapter to the same value.
- `use_internal_addr: true` makes Harbor send its internal registry address. The
  adapter must be able to resolve and reach that address.
- Do not make the adapter the system default scanner if projects should keep
  Trivy.

Then choose the scanner for a project in the Harbor UI (Project, Scanner), or with
the API. The scanner id comes from `GET /api/v2.0/scanners`.

```sh
curl -sSf -X PUT "https://<harbor-host>/api/v2.0/projects/<project>/scanner" \
  -H "Content-Type: application/json" \
  -u "<user>:<password>" \
  -d '{"uuid": "<scanner-id>"}'
```

## Start an SBOM scan

```sh
curl -sSf -X POST \
  "https://<harbor-host>/api/v2.0/projects/<project>/repositories/<repo>/artifacts/<ref>/scan" \
  -H "Content-Type: application/json" \
  -u "<user>:<password>" \
  -d '{"scan_type": "sbom"}'
```

Harbor calls `POST /api/v1/scan` on the adapter and polls
`GET /api/v1/scan/{id}/report`. The adapter answers 302 with `Refresh-After: 5`
until the scan is done, then 200, or 500 if it failed. Harbor stores the SPDX
document as an `sbom.harbor` accessory of the image.

## How the image is read

The adapter first asks the registry for an SBOM that Harbor stored earlier. If it
finds one, it converts that document and does not pull the image. In a scan started
by Harbor this does not happen, because Harbor deletes the old SBOM first.

Otherwise it runs `syft scan registry:<ref>`, which pulls the image and writes both
documents. The credentials from Harbor's request go to syft in the environment
variables `SYFT_REGISTRY_AUTH_AUTHORITY`, `SYFT_REGISTRY_AUTH_USERNAME` and
`SYFT_REGISTRY_AUTH_PASSWORD`, not on the command line. syft does not inherit the
adapter's environment, so it does not see the Dependency-Track key or the Redis
URL. Its update check is switched off.

**HTTP registries.** If the registry URL in the scan request starts with
`http://`, the adapter sets `SYFT_REGISTRY_INSECURE_USE_HTTP=true` for that scan.
There is nothing to configure.

**Private CA.** Set `SCANNER_SYFT_REGISTRY_CA_CERT` to one PEM file. The file may
hold several certificates. A directory does not work. The adapter reads the file at
startup and exits if it has no usable certificate. In Kubernetes:

```yaml
env:
  - name: SCANNER_SYFT_REGISTRY_CA_CERT
    value: /etc/syft/ca/harbor-ca.pem
volumeMounts:
  - name: registry-ca
    mountPath: /etc/syft/ca
    readOnly: true
```

The setting covers the pull and the size check. The lookup of a stored SBOM does
not use it. With a private CA that lookup fails and the image is pulled.

`SCANNER_SYFT_INSECURE_TLS_SKIP_VERIFY=true` switches off certificate checks for
the registry. It is for development only and logs a warning at startup.

**Time limit.** One job, from the lookup to the upload, may take
`SCANNER_SYFT_TIMEOUT` plus 30 seconds. The default is 5 minutes and 30 seconds. One
request to Dependency-Track may take `SCANNER_DTRACK_TIMEOUT`, 60 seconds by
default, inside that limit.

**Disk.** Each job gets its own directory under `SCANNER_SYFT_WORK_DIR`. The adapter
deletes it after the job, and removes leftovers at startup. Put it on disk with a
size limit, for example an `emptyDir` with `sizeLimit`. A tmpfs counts against the
memory limit.

## When a scan or an upload fails

- By default a failed upload does not fail the scan. Set
  `SCANNER_DTRACK_FAIL_SCAN_ON_UPLOAD_ERROR=true` to fail it. The reason is then in
  the Harbor scan log.
- An image over `SCANNER_SYFT_MAX_IMAGE_SIZE` fails before the pull, with the size
  and the limit in the Harbor scan log.
- A failed pull often shows only `[SyftExec] running syft: exit status 1`. The
  adapter runs syft with `-q`, and syft then prints no reason. We saw this for a
  missing digest and for a refused connection. To see the reason, run
  `syft scan registry:<ref>` by hand from the same network. The categories
  `RegistryPullAuth`, `RegistryPullTransport` and `RegistryPull` depend on that
  missing text, so do not build alerts on them.
- `the configured scanner Dependency-Track does not support scanning artifact with
  mime type ...` in Harbor can mean that the adapter is not running. Check its log.
  After it is back, Harbor can refuse scans for up to 30 seconds more.

## Observing it

`GET /metrics` is on by default (`SCANNER_API_SERVER_METRICS_ENABLED`). The full
list is in the [README](../README.md#metrics). Watch these:

- `harbor_scanner_dependencytrack_bom_upload_failures_total`: uploads that did not
  reach Dependency-Track. With the default settings Harbor does not show them.
- `harbor_scanner_dependencytrack_scans_total{outcome="failure"}`: failed scans, by
  `category`.
- `harbor_scanner_dependencytrack_scans_total{category="Expired"}`: jobs that waited
  in the queue longer than their record lived.
- `harbor_scanner_dependencytrack_queue_wait_seconds`: if this grows, add replicas.
- `harbor_scanner_dependencytrack_image_probe_failures_total`: scans that ran
  without the size check.

`GET /probe/healthy` always answers 200 while the process serves HTTP.
`GET /probe/ready` checks Redis. It does not check Dependency-Track.

### How long Harbor will actually wait

Harbor's scan job has a 30 minute timer, but it starts again after every answer
from the adapter (`src/pkg/scan/job.go`). It limits the gap between two answers, not
the whole wait.

The limit that counts is `SCANNER_STORE_REDIS_SCAN_JOB_TTL`, 1 hour by default. It
starts when the job is queued and starts again at each status change. When the
record expires, the adapter answers 404 and the scan fails. Set it higher than the
longest wait in the queue, and higher than the job time limit above.

Harbor reads `Refresh-After` as an 8-bit number, so a value over 127 is ignored and
Harbor uses its own default.

### Memory sizing

syft uses more memory for larger images. If the container runs out of memory, all
scans in it stop, not only the large one. `SCANNER_SYFT_MAX_IMAGE_SIZE` refuses an
image above the given compressed size before the pull. The default is 1 GiB
(`1073741824`), and `0` switches it off.

What we measured with syft 1.51.0, one scan at a time:

| Image | Compressed size | Peak memory of the adapter |
|---|---|---|
| small Alpine image | 6.9 MB | 256 MB |
| `haskell:9` | 826 MB | 806 MB |

This is one large image, and others can need more. The text of the size error
estimates 4.7 times the compressed size. That number is from before the adapter
used syft, and it did not match this measurement.

- Change the size cap and the container memory limit together.
- Keep `SCANNER_JOB_QUEUE_WORKER_CONCURRENCY` at `1` and add replicas instead. Each
  scan that runs at the same time needs its own memory.
- The size check reads only the manifest. An image over the cap fails with the
  category `ImageTooLarge` and is not pulled. If the manifest cannot be read, the
  scan runs without the check, and
  `harbor_scanner_dependencytrack_image_probe_failures_total` goes up.

## What is stored in Redis

Each job has one record, compressed with gzip, with the SBOM in it once the scan is
done. It lives for `SCANNER_STORE_REDIS_SCAN_JOB_TTL`. A record may not be larger
than 64 MiB before compression.

A queued job holds the whole scan request, with the registry credential Harbor
sent. Keep this Redis private to the adapter or protect it with a password, and do
not share it with tenants you do not trust.

`SCANNER_STORE_BACKEND=memory` keeps everything in the process instead. Jobs and
reports are gone after a restart. Use it for development only.
