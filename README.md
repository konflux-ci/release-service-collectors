# Release Service Collectors

Collection of scripts run by the Collector Framework on the Release Service of Konflux.

## Usage

### Jira Issues

The Jira collector works by running a JQL (Jira Query Language) query against Jira Cloud. It
requires a k8s secret defined on the cluster. This secret should reside in the same namespace as the Release.

The secret must contain:
- `email`: Service account email for Jira Cloud authentication
- `apitoken`: API token generated at [id.atlassian.com](https://id.atlassian.com/manage-profile/security/api-tokens)

`--url` must point at a real external Jira instance, since these credentials are sent to it as
Basic auth. It is validated and rejected if it:
- does not use `https`
- contains embedded userinfo (`user:pass@host`)
- is a raw IP address rather than a hostname
- is (or resolves to) `localhost`, a private/loopback/link-local address, or a cluster-internal
  DNS suffix (`.local`, `.internal`, `.svc`, `.cluster.local`, `.localdomain`)

Example of k8s secret:
```
{
  "kind": "Secret",
  "apiVersion": "v1",
  "metadata": {
    "name": "jira-collectors-secret",
    "namespace": "dev-release-team-tenant"
  },
  "data": {
    "email": "Y252LWNpLXJlbGVhc2UtZ3JvdXArY252LWRvd25zdHJlYW0tYm90QHJlZGhhdC5jb20=",
    "apitoken": "QVRBVFQzeEZmR0YwVmpPUC4uLg=="
  },
  "type": "Opaque"
}
```

Example execution:
```
$ python lib/jira.py <tenant/managed> \
  --url https://redhat.atlassian.net \
  --query 'project = KONFLUX AND status = "NEW" AND fixVersion = CY25Q1' \
  --secretName jira-collectors-secret \
  --limit 50 \
  --release release.json \
  --previousRelease previous_release.json 
{
  "releaseNotes": {
    "issues": {
      "fixed": [
        { "id": "CPAAS-1234", "source": "redhat.atlassian.net", "summary": "summary 1..", "cveid": "CVE-2345" },
        { "id": "CPAAS-5678", "source": "redhat.atlassian.net", "summary": "summary 2..", "cveid": "CVE-2349" }
      ]
    }
  }
}
```

### Fixed CVE

The Fixed CVE collector reports the CVEs that were fixed between two consecutive
releases. For each component in the current release, it compares the
vulnerabilities of the previously released container image against the newly
built one using Red Hat Advanced Cluster Security (RHACS) through
[`diffused-lib`](https://pypi.org/project/diffused-lib/), and returns the CVEs
that are no longer present.

Example execution:
```
$ python lib/fixed-cve.py <tenant/managed> \
  --release release.json \
  --previousRelease previous_release.json

{
    "releaseNotes": {
        "cves":  [
             { "key": "CVE-2024-1234", "component": "my-component" },
             { "key": "CVE-2024-5678", "component": "my-component" }
        ]
    }
}
```

Only CVE-format keys (e.g. `CVE-2024-1234`) are included; advisory ids from
other ecosystems (e.g. GHSA) are filtered out. Components that cannot be
compared (missing container image, scan error, or newly added in this release)
are logged and produce no CVE entries.

### CVE

The CVE collector scans the container image(s) of the current release with Red Hat
Advanced Cluster Security (RHACS) through
[`diffused-lib`](https://pypi.org/project/diffused-lib/). Unlike the Fixed CVE
collector this is not a diff: only the current image is scanned, since the check is
an absolute property of the image being released.

The scan is filtered to the Critical/Important CVEs that carry an RHSA advisory,
grouped per RHSA with each RHSA's `released_on` date fetched from the
[Red Hat Security Data API](https://docs.redhat.com/en/documentation/red_hat_security_data_api/1.0/),
and emitted as a compact summary. The raw scan never leaves the collector, so the
large per-component vulnerability list is not persisted to the release status.

Example execution:
```
$ python lib/cve.py <tenant/managed> \
  --release release.json

{
    "rhsa": {
        "CRITICAL": [
            {
                "advisory": "RHSA-2024:5678",
                "released_on": "2024-08-03T14:37:22Z",
                "cves": ["CVE-2024-5678"],
                "components": ["my-component"]
            }
        ],
        "IMPORTANT": [
            {
                "advisory": "RHSA-2024:1234",
                "released_on": "2024-10-01T14:37:22Z",
                "cves": ["CVE-2024-1234"],
                "components": ["my-component", "other-component"]
            }
        ]
    }
}
```

Both buckets are always present (empty list when nothing is found). Each RHSA appears
once, in the bucket of the most severe CVE severity present for it; CVE ids and
Konflux components are deduped and sorted; `released_on` is copied verbatim from the
Security Data API.

**Fail-open (default).** By default (`CVE_FAIL_OPEN=true`) the collector must not impact
the release: any error (a scan failure or ACS being unreachable, a missing container
image, an RHSA with no Security Data API entry, etc.) is logged and the collector still
exits 0 with a valid — possibly empty — `rhsa` summary. In this mode the output carries an
extra `cve_scan` diagnostics key so a consumer can tell an incomplete scan from a clean
one; **empty `rhsa` buckets do not mean "no vulnerabilities" unless `cve_scan.status` is
`complete`**:

```json
{
    "rhsa": {"CRITICAL": [], "IMPORTANT": []},
    "cve_scan": {
        "status": "complete | partial | failed",
        "components_requested": 3,
        "components_scanned": 2,
        "errors": [{"component": "my-component", "message": "..."}]
    }
}
```

A component that fails to scan is skipped and the others are still reported. An internal
time budget (`CVE_TIME_BUDGET_SECONDS`, default 800s, below the run-collectors task
timeout) bounds each scan to the time remaining and stops early with partial results
rather than letting the task timeout kill the process.

**Fail-closed (`CVE_FAIL_OPEN=false`).** Restores the original behavior: any scan failure
(including ACS being unreachable), a missing container image, or an RHSA with no Security
Data API entry fails the whole collector with a non-zero exit code (and no `cve_scan`
key), so a release cannot pass on an image that could not be scanned and graded.

### Gitlog CVE

The Gitlog CVE collector works by running the command against a git repository.
It requires 2 files currentRelease json file and previousRelease json file.
The script retrieves all the components from the currentRelease.
It checks what CVEs were added to the git log between the current to previous release
and returns all the relevant CVEs per component.

**Optimizations:**
- Uses blobless clones (`--filter=blob:none`) to minimize memory and disk usage
- Caches cloned repositories so components sharing the same git URL only clone once
- Automatically cleans up temporary directories on exit

Example execution:
```
$python lib/gitlog-cve.py <tenant/managed> \
  --release release.json \
  --previousRelease previous_release.json

{
    "releaseNotes": {
        "cves":  [
             { "key": "CVE-3444", "component": "my-component" },
             { "key": "CVE-3445", "component": "my-component" }
        ]
    }
}
```

The Gitlog CVE collector supports private repositories. First you need to specify a
`--secretName` referencing a Kubernetes secret. The secret should
be in the following form:

```
{
  "kind": "Secret",
  "apiVersion": "v1",
  "metadata": {
    "name": "cve-collectors-secret",
    "namespace": "dev-release-team-tenant",
  },
  "data": {
    "my-group.my-repo": "c2NvdHRvCg==",
    ...
  },
  "type": "Opaque"
}
```

Each key on the secret should have a private key as value. If a key matches
a repository listed in the snapshot related with the release, the private key
is used for cloning the repository. The comparison strips the scheme from the
repositories listed on the snapshots. So to match the repository `https://gitlab.com/my-group/my-repo`
you need to specify `my-group.my-repo` on the Secret. Note the dot (`.`) to separate
the group from the repository.

The URL used for
cloning with SSH is derived from the HTTPS URL of the repository, so
`https://gitlab.com/my-group/my-repo` becomes `git@gitlab.com:my-group/my-repo`.
The private key is passed using the environment variable `GIT_SSH_COMMAND`.

### Single Component Gitlog CVE

The Single Component Gitlog CVE collector is optimized for **monorepos** where many components
share the same git repository. Instead of processing all components in the snapshot
(which would clone the same repo multiple times), it only processes the single component
that triggered the build.

The component is identified via the Snapshot's labels:
- `test.appstudio.openshift.io/type` must be `component`
- `appstudio.openshift.io/component` contains the component name

Additionally, it filters git log to only examine commits affecting the component's
`source.git.context` subdirectory, avoiding false positives from CVE mentions in
other components' commits.

Example execution:
```
$ python lib/single-component-gitlog-cve.py <tenant/managed> \
  --release release.json \
  --previousRelease previous_release.json

{
    "releaseNotes": {
        "cves":  [
             { "key": "CVE-3444", "component": "my-component" },
             { "key": "CVE-3445", "component": "my-component" }
        ]
    }
}
```

**When to use this collector vs the regular Gitlog CVE collector:**
- Use `single-component-gitlog-cve` for monorepos with many components sharing the same git URL
- Use `gitlog-cve` for applications where each component has its own repository

The `single-component-gitlog-cve` collector uses blobless clones (`--filter=blob:none`) and
caches cloned repositories, significantly reducing memory usage and execution time.

If the Snapshot doesn't have the required labels (e.g., manually created snapshots),
the collector returns an empty CVE list and logs a warning suggesting to use the
regular `gitlog-cve` collector instead.

This collector supports the same `--secretName` option as the regular `gitlog-cve` collector
for private repositories.

### Single Component Simple JIRA

The Single Component Simple JIRA collector scans commit messages for JIRA issue keys
and filters them by specified project key prefixes. This is useful when you want to
extract JIRA references from commit messages without querying the JIRA API.

**Important:** Only issues prefixed with "Fixes" or "Fixed" are matched (case insensitive).
This prevents false positives from URLs or casual mentions. For example:
- `Fixes HUM-1234` - matched
- `Fixed HUM-1234` - matched  
- `http://jira.com/browse/HUM-1234` - NOT matched
- `Related to HUM-1234` - NOT matched

The component is identified via the Snapshot's labels:
- `test.appstudio.openshift.io/type` must be `component`
- `appstudio.openshift.io/component` contains the component name

Example execution:
```
$ python lib/single-component-simplejira.py <tenant/managed> \
  --release release.json \
  --previousRelease previous_release.json \
  --jiraProjectKey HUM \
  --jiraProjectKey ABC \
  --jiraServer issues.redhat.com

{
    "releaseNotes": {
        "issues": {
            "fixed": [
                { "id": "HUM-1234", "component": "my-component", "source": "issues.redhat.com", "public": true },
                { "id": "ABC-5678", "component": "my-component", "source": "issues.redhat.com", "public": true }
            ]
        }
    }
}
```

**Parameters:**
- `--jiraProjectKey`: JIRA project key prefix to filter issues. Can be specified multiple
  times to include issues from multiple projects. For example, `--jiraProjectKey HUM`
  will match `HUM-1234` but not `ABC-456`.
- `--jiraServer`: JIRA server hostname (e.g., `issues.redhat.com`). Included in the output
  for each issue to identify the source JIRA instance.

**When to use this collector vs the regular Jira collector:**
- Use `single-component-simplejira` when you want to extract JIRA issue keys directly
  from commit messages without needing JIRA API access
- Use `jira` when you need to run JQL queries against a JIRA instance to get issue details

This collector supports the same `--secretName` option as the Gitlog CVE collectors for
private repositories.

If the Snapshot doesn't have the required labels (e.g., manually created snapshots),
the collector returns an empty issues list and logs a warning.

### Convert YAML to JASON

This script gets a yaml file with jinja2 code and convert to json data.
This script doesn't run the jinja2 to render values.

Example execution:
```
python lib/convertyaml.py \
    tenant \
    --git https://gitlab.cee.redhat.com/gnecasov/container-errata-templates.git \
    --branch main \
    --path RHEL/XXXXX.yaml \
    --release release.json \
    --previousRelease previous_release.json 


{ "releaseNotes":
    {
        "synopsis": "{% if advisory.spec.type == \"RHSA\" %} RHSA {% endif %}\n", 
        "solution": "{% if advisory.spec.type == \"RHSA\" %} RHSA {% endif %}\n",
        "description": "{{Problem_description}}\n"
    }
}

```


## Tests

To install `pytest` you can do:

```
python -m venv venv
source venv/bin/activate
python -m pip install pytest
```

To run the tests, have `pytest` available and run:

```
python -m pytest
```
