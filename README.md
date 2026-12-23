# bola-scanner

[![CI](https://github.com/Breyes05/bola-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Breyes05/bola-scanner/actions/workflows/ci.yml)

A command-line tool that answers one question about an API: **can user B get to user A's data?**

Give it an OpenAPI spec and two test accounts. It creates objects as the first user, then tries to
read, list, edit and delete them as the second user and with no login. It reports each confirmed
leak with a curl command that reproduces it, and exits non-zero so a CI build fails.

This targets **Broken Object Level Authorization** (BOLA, also called IDOR), #1 on the
[OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/).

```
invoices
  [LEAK]    GET /invoices/{id}       alice ✓ 200  bob ✓ 200  anonymous ✗ 401
            why:      another user can see the owner's object
            evidence: the response contains the marker bola-e4dcfe27d4c1 planted in alice's object
            proof:    curl -i -X GET -u bob 'http://localhost:8080/invoices/1'
  [SAFE]    PUT /invoices/{id}       alice ✓ 200  bob ✗ 404  anonymous ✗ 401
  [LEAK]    DELETE /invoices/{id}    alice ✓ 204  bob ✓ 204  anonymous ✗ 401
            why:      another user can delete the owner's object
            evidence: afterwards alice's GET /invoices/{id} no longer returned the object deleted by bob
```

**Benchmark:** against the bundled vulnerable app, it finds **4 of 4** planted flaws with **0 false
alarms** in 13 checks, and reports all 13 SAFE once the flaws are fixed (`scripts/e2e.sh`, run on
every push). Results on real APIs, and what they taught me, are in the
[write-up](docs/WRITEUP.md).

## How it decides

Every object the scanner creates contains a unique marker (`bola-<12 hex chars>`).

- **Reads** (GET one object, GET a list) count as *granted* only if the response body contains the
  marker. Status codes alone aren't trusted, because some APIs return `200` with an error message.
- **Writes** (PUT/PATCH, DELETE, creating a child inside someone else's parent) are never judged by
  status code. After each attempt, the owner checks whether the change actually happened: did the
  new marker appear, is the object gone? An API that applies a change but returns `403` is still
  caught.

Each check runs three times: as the owner, as the other user and anonymously.

| owner   | other   | anonymous | reads       | writes  |
|---------|---------|-----------|-------------|---------|
| granted | granted | denied    | **LEAK**    | **LEAK** |
| granted | denied  | granted   | **LEAK**    | **LEAK** |
| granted | granted | granted   | REVIEW (public on purpose?) | **LEAK** |
| granted | denied  | denied    | SAFE        | SAFE    |
| denied  | any     | any       | INVALID     | INVALID |

Writes have no REVIEW row: public read access is often intended, but letting anyone change someone
else's data almost never is. INVALID means the owner couldn't do it either, so the test proves
nothing. It fails the build rather than passing silently.

Exit codes: `0` no leaks · `1` leak found · `2` scan error, invalid test, or nothing tested.

## How it finds what to test

From REST conventions in the spec:

- `POST /invoices` creates objects that live at `/invoices/{x}`
- GET/PUT/PATCH/DELETE on `/invoices/{x}` act on one object, and GET `/invoices` lists them
- `POST /projects/{p}/notes` is nested: the scanner creates a project first, then a note inside it

It builds request bodies from the schemas (types, `required`, `enum`, `example`, min/max limits,
formats), skips `readOnly` fields, and puts the marker in a free-text field such as `description` or
`name`. IDs are read from `$.id` or similar fields, or from the `Location` header.

Anything it can't link is listed under **Not tested** with the reason, so its coverage is never
overstated. A config file fixes what conventions get wrong (see below).

## Safety

- **Writes are off by default.** PUT/PATCH/DELETE and nested-create tests change data on the target,
  so they only run with `--allow-writes`. Point it at a test environment, never production.
- The scanner only modifies objects it created itself.
- Secrets never appear in output: proofs use `-u bob` (curl prompts for the password) or
  `$OTHER_AUTHORIZATION`-style shell variables.

## Run it

Requires Java 21 and Maven.

```bash
(cd vulnerable-app && mvn package) && (cd scanner && mvn package)

java -jar vulnerable-app/target/vulnerable-app-0.1.0.jar          # terminal 1

# terminal 2: quickest form, HTTP Basic, reads only
java -jar scanner/target/bola-scanner.jar \
  --spec http://localhost:8080/v3/api-docs --owner alice:alice-password --other bob:bob-password

# full scan: JWT login, config overrides, writes, JSON report
java -jar scanner/target/bola-scanner.jar \
  --config examples/vulnerable-app.bola.yml --allow-writes --json report.json

# benchmark: flaws on, then off
scripts/e2e.sh
```

### Options

| flag | |
|---|---|
| `--spec FILE\|URL` | OpenAPI 3.0/3.1 spec |
| `--base-url URL` | defaults to the config's `target`, then the spec's first server |
| `--owner USER:PASS`, `--other USER:PASS` | the two accounts (HTTP Basic, or the login flow below) |
| `--owner-header 'NAME: VALUE'` | send a fixed header instead, e.g. a token you already have (repeatable) |
| `--login 'POST /auth/login'` | log in with `{"username","password"}` and use `$.token` as a Bearer token |
| `--config FILE` | bola.yml, see below |
| `--allow-writes` | include PUT/PATCH/DELETE and nested-create tests |
| `--json FILE` | also write a machine-readable report |
| `--sarif FILE` | also write SARIF 2.1.0 for GitHub code scanning |
| `-v` | log every request to stderr |

### In GitHub Actions

Run it against a disposable deployment of your API (for example, one started in an earlier step):

```yaml
- uses: Breyes05/bola-scanner@main
  id: bola
  with:
    config: bola.yml              # or spec / base-url / owner / other
    owner: ${{ secrets.BOLA_OWNER }}   # user:password
    other: ${{ secrets.BOLA_OTHER }}
    allow-writes: "true"          # only against a throwaway environment
- uses: github/codeql-action/upload-sarif@v4   # findings in the Security tab
  if: always()
  with:
    sarif_file: ${{ steps.bola.outputs.sarif }}
```

The step fails on a leak (`fail-on-leak: "false"` to only report), and always fails if the scan
couldn't run. Outputs: `exit-code`, `leaks`, `json`, `sarif`. This repo's own
[CI](.github/workflows/ci.yml) uses the action against the vulnerable app and checks it finds
exactly the 4 planted flaws.

### Config file

Every field is optional, and command-line flags win. `${VAR}` and `${VAR:-default}` are read from
the environment, so secrets can come from CI.

```yaml
target: http://localhost:8080
spec: http://localhost:8080/v3/api-docs

auth:
  login:                                  # omit to use HTTP Basic
    request: POST /auth/login
    body: {"username": "{username}", "password": "{password}"}
    token: $.token                        # where the token is in the response
    header: "Authorization: Bearer {token}"

users:
  owner: {username: alice, password: "${ALICE_PASSWORD}"}
  other: {headers: {X-Api-Key: "${BOB_API_KEY}"}}   # or fixed headers

resources:
  invoices:                               # inferred name, or any name with 'create'
    create: POST /invoices
    id: $.data.id                         # where the new ID is (default: auto-detect)
    markerField: description              # which field carries the marker (default: auto)
    parent: projects                      # for nested paths conventions can't link
    endpoints:                            # extra endpoints that act on these objects
      - GET /safe/invoices/{id}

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
  auth/           Basic, fixed headers, login flow
  run/            creates objects, runs checks, confirms writes
  check/          the decision tables
  report/         text and JSON output
vulnerable-app/   Spring Boot 3.5 target with planted flaws and correct twins
examples/         configs for the vulnerable app, job-tracker and OWASP crAPI
scripts/e2e.sh    benchmark: planted flaws must be found exactly
action.yml        reusable GitHub Action
docs/WRITEUP.md   the write-up: design, results on real APIs, lessons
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

What it can't do yet:

- **IDs only in path parameters.** IDs passed in query strings or bodies (`?invoiceId=`) aren't tested.
- **JSON only**, and the marker must go in a top-level string field that the API echoes back.
- **Pagination.** If the owner's new object isn't on the first page of a list, that list check
  reports INVALID instead of guessing.
- **No cleanup.** Test objects created as the owner stay on the target.
- **No token refresh.** Tokens must last for the whole scan.
- **Two users, one role.** Checking whether a regular user can call admin-only functions (BFLA,
  OWASP API #5) is a different problem.

## Related tools

Multi-user authorization testing isn't new. [Autorize](https://github.com/PortSwigger/autorize) and
[AuthMatrix](https://github.com/SecurityInnovation/AuthMatrix) do it inside Burp Suite by replaying
traffic you capture by hand, and several commercial API scanners cover BOLA. This project is a small,
proxy-free CLI that runs in CI, works from an OpenAPI spec without recorded traffic, confirms writes
instead of trusting status codes, and reports what it couldn't test.

## Roadmap

1. ~~Weekend test: one app, one flaw, hardcoded scanner~~
2. ~~OpenAPI specs, edit/delete/list/nested checks, JWT login, config file, JSON report~~
3. Flag Spring endpoints with no visible ownership check (static analysis)
4. Results on crAPI and a real app, GitHub Action (SARIF), write-up (in progress: CI, the Action,
   SARIF and the write-up are done; the crAPI follow-up scan is next)
