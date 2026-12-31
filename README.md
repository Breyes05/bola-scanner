# bola-scanner

[![CI](https://github.com/Breyes05/bola-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Breyes05/bola-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A command-line tool and GitHub Action that answers one question about an API: **can user B get to
user A's data?**

Give it an OpenAPI spec and two test accounts. It creates objects as the first user, then tries to
read, list, edit and delete them as the second user and with no login. It reports each confirmed
leak with a curl command that reproduces it, and exits non-zero so a CI build fails.

This targets **Broken Object Level Authorization** (BOLA, also called IDOR), #1 on the
[OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/).

```
vehicles
  [LEAK]    GET /identity/api/v2/vehicle/{vehicleId}/location   alice ✓ 200  bob ✓ 200  anonymous ✗ 401
            why:      another user can see the owner's object
            evidence: the response contains the marker 31.284788 planted in alice's object
            proof:    curl -i -X GET -H "Authorization: $OTHER_AUTHORIZATION" 'http://localhost:8888/identity/api/v2/vehicle/a660…/location'
```
*Above: OWASP crAPI leaking another user's vehicle location (output shortened). The marker is the
owner's own latitude.*

## Results

| target | what it shows |
|---|---|
| bundled vulnerable app | **4 of 4** planted flaws found, **0 false alarms** in 13 checks; all 13 SAFE once fixed. Runs on every push. |
| [job-tracker](https://github.com/Breyes05/job-tracker) (FastAPI) | Runs in its CI on every push (5 of 5 SAFE). A [demo PR](https://github.com/Breyes05/job-tracker/pull/18) that removed one ownership check failed the build, with exactly that endpoint flagged. |
| [OWASP crAPI](https://github.com/OWASP/crAPI) v1.1.6 | Baseline: 2 flags, both false alarms. With a short config: **the vehicle-location flaw confirmed**, 0 false alarms. |

The [write-up](docs/WRITEUP.md) covers how it works, these results, and what they taught me.

## How it decides

Every object the scanner creates contains a unique marker (`bola-<12 hex chars>`).

- **Reads** (GET one object, GET a list) count as *granted* only if the response body contains the
  marker. Status codes alone aren't trusted, because some APIs return `200` with an error message.
- **Writes** (PUT/PATCH, DELETE, creating a child inside someone else's parent object) are never
  judged by status code. After each attempt, the owner checks whether the change actually happened:
  did the new marker appear, is the object gone? An API that applies a change but returns `403` is
  still caught.

Each check runs three times: as the owner, as the other user and anonymously.

| owner   | other   | anonymous | reads       | writes  |
|---------|---------|-----------|-------------|---------|
| granted | granted | denied    | **LEAK**    | **LEAK** |
| granted | denied  | granted   | **LEAK**    | **LEAK** |
| granted | granted | granted   | REVIEW (public on purpose?) | **LEAK** |
| granted | denied  | denied    | SAFE        | SAFE    |
| denied  | any     | any       | INVALID     | INVALID |

- Writes have no REVIEW row: public read access is often intended, but letting anyone change someone
  else's data almost never is.
- Resources marked `shared` (forum posts, a product catalog) are meant to be visible to every
  logged-in user: another user seeing them is SAFE, and only anonymous access is a leak. Writes to
  them are still owner-only.
- INVALID means the owner couldn't do it either, so the test proves nothing. It fails the build
  rather than passing silently.

Exit codes: `0` no leaks · `1` leak found · `2` scan error, invalid test, or nothing tested.

## How it finds what to test

From REST conventions in the spec:

- `POST /invoices` creates objects that live at `/invoices/{x}`
- GET/PUT/PATCH/DELETE on `/invoices/{x}` act on one object, and GET `/invoices` lists them
- `POST /projects/{p}/notes` is nested: the scanner creates a project first, then a note inside it

It builds request bodies from the spec's examples and schemas (types, `required`, `enum`, min/max
limits, formats), skips `readOnly` fields, and puts the marker in a free-text field such as
`description`, `name` or `notes`. IDs are read from `$.id` or similar fields, or from the `Location`
header.

Anything it can't link is listed under **Not tested** with the reason, so its coverage is never
overstated. A config file fixes what conventions get wrong (see below).

## Safety

- **Writes are off by default.** Update, delete and nested-create tests change data on the target,
  so they only run with `--allow-writes`. Point it at a test environment, never production.
- The scanner only modifies objects it created itself. Existing objects (see `existing` below) are
  only ever read.
- Secrets never appear in output: proofs use `-u bob` (curl prompts for the password) or
  `$OTHER_AUTHORIZATION`-style shell variables.

## Install

Download the jar from the [latest release](https://github.com/Breyes05/bola-scanner/releases/latest).
It needs only Java 21:

```bash
curl -fLO https://github.com/Breyes05/bola-scanner/releases/latest/download/bola-scanner.jar
curl -fLO https://github.com/Breyes05/bola-scanner/releases/latest/download/bola-scanner.jar.sha256
shasum -a 256 -c bola-scanner.jar.sha256      # or sha256sum -c on Linux
java -jar bola-scanner.jar --help
```

Every release jar is built by [CI](.github/workflows/release.yml) from the tagged commit, with tests,
and carries a signed build-provenance attestation. To confirm a jar came from this repository:
`gh attestation verify bola-scanner.jar --repo Breyes05/bola-scanner`.

To build it yourself instead: `cd scanner && mvn package` (needs Maven), which produces
`scanner/target/bola-scanner.jar`.

## Run it

The commands below build from source so they can also start the bundled vulnerable app (Java 21 and
Maven). With a downloaded jar, use `java -jar bola-scanner.jar` in place of
`java -jar scanner/target/bola-scanner.jar`.

```bash
(cd vulnerable-app && mvn package) && (cd scanner && mvn package)

java -jar vulnerable-app/target/vulnerable-app-0.1.0.jar          # terminal 1

# terminal 2: quickest form, HTTP Basic, reads only
java -jar scanner/target/bola-scanner.jar \
  --spec http://localhost:8080/v3/api-docs --owner alice:alice-password --other bob:bob-password

# full scan: JWT login, config overrides, writes, JSON and SARIF reports
java -jar scanner/target/bola-scanner.jar \
  --config examples/vulnerable-app.bola.yml --allow-writes --json report.json --sarif report.sarif

# benchmark: flaws on, then off
scripts/e2e.sh
```

### Options

| flag | |
|---|---|
| `--spec FILE\|URL` | OpenAPI 3.0/3.1 spec |
| `--base-url URL` | defaults to the config's `target`, then the spec's first server |
| `--owner USER:PASS`, `--other USER:PASS` | the two accounts (HTTP Basic, or the login flow below) |
| `--owner-header 'NAME: VALUE'`, `--other-header …` | send a fixed header instead, e.g. a token you already have (repeatable) |
| `--login 'POST /auth/login'` | log in with `{"username","password"}` and use `$.token` as a Bearer token |
| `--config FILE` | bola.yml, see below |
| `--allow-writes` | include update, delete and nested-create tests |
| `--json FILE` | also write a machine-readable report |
| `--sarif FILE` | also write SARIF 2.1.0 for GitHub code scanning (`--sarif-anchor` picks the file results point at) |
| `-v` | log every request to stderr |

### In GitHub Actions

Run it against a disposable deployment of your API, for example one started in an earlier step:

```yaml
- uses: Breyes05/bola-scanner@v1
  id: bola
  with:
    config: bola.yml                   # or spec / base-url / owner / other
    owner: ${{ secrets.BOLA_OWNER }}   # user:password
    other: ${{ secrets.BOLA_OTHER }}
    allow-writes: "true"               # only against a throwaway environment
- uses: github/codeql-action/upload-sarif@v4   # findings in the Security tab
  if: always()
  with:
    sarif_file: ${{ steps.bola.outputs.sarif }}
```

The Action downloads the release jar matching its version and verifies its checksum, so it only
needs Java (set `build-from-source: "true"` to compile instead). The step fails on a leak (set
`fail-on-leak: "false"` to only report), and always fails if the scan couldn't run. Outputs: `exit-code`, `leaks`, `json`, `sarif`. A summary of the leaks appears on the
run's page. This repo's own [CI](.github/workflows/ci.yml) runs the action against the vulnerable
app and checks it finds exactly the 4 planted flaws.

### Config file

Every field is optional, and command-line flags win. `${VAR}` and `${VAR:-default}` are read from
the environment, so secrets can come from CI.

```yaml
target: http://localhost:8080
spec: http://localhost:8080/v3/api-docs

auth:
  login:                                  # omit to use HTTP Basic
    request: POST /auth/login
    format: json                          # or form (e.g. FastAPI's OAuth2PasswordRequestForm)
    body: {"username": "{username}", "password": "{password}"}
    token: $.token                        # where the token is in the response
    header: "Authorization: Bearer {token}"

users:
  owner: {username: alice, password: "${ALICE_PASSWORD}"}
  other: {headers: {X-Api-Key: "${BOB_API_KEY}"}}   # or fixed headers

resources:
  invoices:                               # an inferred name, or any name with 'create' or 'existing'
    create: POST /invoices
    id: $.data.id                         # where the new ID is (default: auto-detect)
    idPattern: 'invoice_id=(\d+)'         # regex for IDs inside links (applied to 'id', or the whole body)
    markerField: description              # which field carries the marker (default: auto)
    body: {currency: EUR}                 # fixed values the scanner can't invent
    parent: projects                      # for nested paths conventions can't link
    endpoints:                            # extra endpoints that act on these objects
      - GET /safe/invoices/{id}
      - GET /reports?invoice_id={id}      # the ID can be a query parameter

  posts:
    shared: true                          # visible to every logged-in user by design

  vehicles:                               # objects the scanner can't create: read the owner's own
    existing:
      request: GET /vehicles
      id: "$[0].id"
      marker: "$[0].vin"                  # a distinctive value from the owner's object (8+ characters)
    endpoints:
      - GET /vehicles/{id}/location

skip:
  - DELETE /account
```

Write endpoint paths as `- item` lists or in quotes. In YAML, `[GET /x/{id}]` doesn't work,
because `{id}` starts a map.

## Layout

```
scanner/          the CLI (Java 21, no Spring): spec → plan → scan → report
  spec/           OpenAPI loading, request-body generation
  plan/           which endpoints belong to which resource
  auth/           Basic, fixed headers, JSON and form login flows
  run/            creates or finds objects, runs checks, confirms writes
  check/          the decision tables
  report/         text, JSON and SARIF output
vulnerable-app/   Spring Boot 3.5 target with planted flaws and correct twins
examples/         configs for the vulnerable app, job-tracker and OWASP crAPI
scripts/e2e.sh    benchmark: planted flaws must be found exactly
action.yml        the GitHub Action
docs/WRITEUP.md   design, results on real APIs, lessons
```

### The vulnerable app

Users `alice`/`alice-password` and `bob`/`bob-password`, via HTTP Basic or `POST /auth/login` (JWT).
Spec at `/v3/api-docs`. Start it with `--demo.planted-flaw.enabled=false` to fix every flaw.

| endpoint | |
|---|---|
| `GET /invoices` | **planted:** lists everyone's invoices |
| `GET /invoices/{id}` | **planted:** no ownership check |
| `PUT /invoices/{id}` | correct |
| `DELETE /invoices/{id}` | **planted:** no ownership check |
| `/safe/invoices/...` | correct twins of all of the above |
| `GET /projects/{projectId}/notes/{noteId}` | **planted:** checks the note is in the project, not that you own the project |
| `PATCH /projects/{projectId}/notes/{noteId}`, `POST .../notes`, `GET .../notes` | correct |

## Limitations

- **JSON only.** Multipart uploads aren't supported, and the marker must go in a top-level text field
  that the API echoes back.
- **Existing objects are read-only.** Writes on them are skipped, because the scanner can't recreate
  what it would destroy.
- **Pagination.** If the owner's new object isn't on the first page of a list, that list check
  reports INVALID instead of guessing.
- **No cleanup.** Test objects created as the owner stay on the target.
- **No token refresh.** Tokens must last for the whole scan.
- **Two users, one role.** Checking whether a regular user can call admin-only functions (BFLA,
  OWASP API #5) is a different problem.
- **Ownership isn't in the spec.** Shared-by-design resources must be marked in the config, or they
  show up as leaks.

## Related tools

Multi-user authorization testing isn't new. [Autorize](https://github.com/PortSwigger/autorize) and
[AuthMatrix](https://github.com/SecurityInnovation/AuthMatrix) do it inside Burp Suite by replaying
traffic you capture by hand, and several commercial API scanners cover BOLA. This project is a small,
proxy-free CLI that runs in CI, works from an OpenAPI spec without recorded traffic, confirms writes
instead of trusting status codes, and reports what it couldn't test.

## Future work

- Static analysis of Spring code to flag endpoints with no visible ownership check, using the
  dynamic scanner's confirmed findings to measure its accuracy
- Multipart request bodies, pagination, and token refresh
- Role-based checks (BFLA)

## License

[MIT](LICENSE). `examples/crapi/crapi-openapi-spec.json` is from OWASP crAPI (Apache-2.0); see
[its source note](examples/crapi/SOURCE.md).
