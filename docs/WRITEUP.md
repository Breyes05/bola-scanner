# Building a scanner that proves broken access control, not just suspects it

*December 2026 · [github.com/Breyes05/bola-scanner](https://github.com/Breyes05/bola-scanner)*

Most API security bugs are about bad input. The most common serious one isn't. **Broken Object
Level Authorization** (BOLA, also called IDOR) is when an API checks *that* you're logged in, but not
*whether the thing you asked for is yours*. Change `/invoices/41` to `/invoices/42` and you're
reading someone else's invoice. It has been #1 on the
[OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
since that list began.

It's also hard to find automatically. A scanner can send `GET /invoices/42` easily. What it can't
easily know is whether invoice 42 *should* be visible to the caller. That depends on who owns it,
and the API spec doesn't say.

I built **bola-scanner**, a command-line tool that answers one question about an API: *can user B
get to user A's data?* This post covers how it decides, the design choices behind it, and what
happened when I pointed it at real APIs instead of the one I wrote to test it.

## The core idea: plant something, then go looking for it

Give the scanner an OpenAPI spec and two test accounts. For each kind of object in the API it:

1. **creates an object as user A**, with a unique random string, the *marker* (`bola-4f9c…`),
   in a text field;
2. **requests it three ways**: as A (the owner), as B, and with no login at all;
3. **checks who actually got the marker back.**

That last step does most of the work. The obvious approach is to compare status codes: 200 means
B got in, 403 or 404 means B was blocked. But status codes lie in both directions. Some APIs return
`200 {"error": "not found"}`, and some leak data in a `500` error page. The scanner counts B as
having seen the object only if B's response body contains the marker. A random 17-character string
doesn't turn up by accident.

**Writes are harder,** and this is the part I'm most pleased with. If B sends `DELETE /invoices/42`
and gets a `403`, did the delete fail? Usually. But an API can do the work and *then* refuse, for
example when the permission check runs after the database call, and a `204` doesn't prove anything
was deleted either. So the scanner never trusts the response to a
write. After every attempted update or delete, **the owner reads the object back**. If B's new
marker shows up, or the object is gone, the write happened, whatever status code B got. One of the
unit tests is a fake API that applies a stranger's update and answers `403 Forbidden`. The scanner
reports it as a leak.

Each check ends in one of four verdicts:

| owner | other user | anonymous | reads | writes |
|---|---|---|---|---|
| ✓ | ✓ | ✗ | **LEAK** | **LEAK** |
| ✓ | ✗ | ✓ | **LEAK** | **LEAK** |
| ✓ | ✓ | ✓ | REVIEW | **LEAK** |
| ✓ | ✗ | ✗ | SAFE | SAFE |
| ✗ | any | any | INVALID | INVALID |

Two rows are deliberate choices:

- **REVIEW exists only for reads.** If everyone, including anonymous callers, can read an object,
  it might be a public blog post rather than a bug, so a human decides. There's no equivalent for
  writes. Public read access is often intended; letting anyone change someone else's data almost
  never is.
- **INVALID fails the build.** If the owner can't read their own object, the test proved nothing,
  maybe because the scanner sent a bad request. Treating that as a pass would mean a broken setup
  silently reports "no vulnerabilities". Exit code 2, not 0.

## Working out what to test

The scanner reads the spec and applies REST conventions: `POST /invoices` creates objects that live
at `/invoices/{id}`, which GET, PUT, PATCH and DELETE act on. `GET /invoices` lists them.
`POST /projects/{projectId}/notes` is nested, so the scanner creates a project first and then a
note inside it. It builds request bodies from the schemas (types, required fields, enums, length and
number limits, formats) and picks a free-text field such as `description` or `notes` for the marker.

Conventions get things wrong, so a small YAML config can add endpoints, set a parent, change where
the ID is in a response, or skip endpoints. More importantly, **anything the scanner can't link to
a create operation is listed under "Not tested" with the reason**. A security tool that says
"0 issues" when it only tested a third of the API is worse than no tool, because it gives false
confidence.

Two more decisions came from thinking about who runs this:

- **Write tests are off by default.** Update, delete and create checks change data, so they run
  only with `--allow-writes`. Someone will point a scanner at production by accident. The default
  should survive that.
- **Proofs never contain secrets.** Each finding comes with a curl command that reproduces it,
  using `-u bob` (curl prompts for the password) or `$OTHER_AUTHORIZATION` instead of a real token.
  The report can be pasted into a ticket safely.

## Results

### 1. The benchmark: a target with known answers

The repo includes a small Spring Boot invoice API with **four planted flaws**: reading one invoice,
listing invoices, deleting an invoice, and reading a note inside someone else's project. The last
one is a realistic mistake: the code checks that the note belongs to the project in the URL, but not
that the caller owns the project. Every flawed endpoint sits next to a correct version, so a
scanner that flags everything gets caught.

| run | checks | leaks found | planted flaws missed | false alarms |
|---|---|---|---|---|
| flaws on | 13 | 4 | 0 | 0 |
| flaws fixed | 13 | 0 | n/a | 0 |

This runs on every push in CI, along with a job that runs the scanner as a GitHub Action and checks
it finds exactly those four. That's a regression test, not evidence the tool works on real APIs,
because I wrote both sides. So I tried two APIs I didn't write for the purpose.

### 2. My own job tracker (FastAPI + Postgres)

[job-tracker](https://github.com/Breyes05/job-tracker) is a REST API I built earlier, with JWT
login, applications, status history and CSV import/export. I ran the scanner against a local copy
with writes enabled.

**Result: 5 of 5 checks SAFE.** Reading, updating, deleting and listing applications all enforce
ownership, and so does the CSV export, which I linked through the config because it's really a
list endpoint. Two endpoints, `GET /applications/{id}/history` and
`POST /applications/{id}/follow-up`, were reported as **not tested**. They hang off an application
but aren't the application itself, and conventions don't cover that pattern.

The more useful result was that **the scanner initially didn't work at all.** Every request failed
with `400 Invalid HTTP request received`. Java's HTTP client tries to upgrade plain `http://`
connections to HTTP/2. Spring's server ignores the attempt; Uvicorn, the server under most FastAPI
apps, rejects it. My benchmark could never have caught that. The fix was one line, pinning HTTP/1.1,
but I'd only have found it by meeting a different stack. Two smaller gaps came out of the same run:
FastAPI logins send form fields, not JSON (now supported), and FastAPI marks optional fields as
"string or null", which the marker picker skipped (fixed).

### 3. OWASP crAPI: a deliberately vulnerable API

[crAPI](https://github.com/OWASP/crAPI) is OWASP's intentionally vulnerable car-services API:
identity, community forum and shop services, 44 operations. I ran v1.1.6 locally in Docker and
scanned it with a config containing **only how to log in**, no hints about where the flaws are.

**Baseline result: 2 checks, both flagged as leaks, 10 endpoints not tested.**

The two flags are honest under the scanner's rules but almost certainly **false positives in
context**: the community forum's posts and the shop's product catalog. Bob can read a post Alice
wrote, which is the point of a forum. The scanner assumes every object belongs to one user, and
some objects are shared by design. That suggests the next feature: a way to mark a resource as
shared, so it's checked against anonymous access only. Telling the two cases apart takes business
knowledge the spec doesn't contain.

The ten untested endpoints explain why crAPI's best-known access-control flaws weren't reached:

- **Objects the scanner can't create.** Vehicles are added with a code that arrives by email, so
  the scanner has no way to create its own test vehicle, and the vehicle endpoints were never linked.
- **IDs outside the path.** Some crAPI endpoints take the object's ID as a query parameter. The
  scanner only substitutes IDs in path segments.
- **Bodies it can't build.** Video upload needs a file (multipart, not JSON), and the order create
  request has no text field to hold a marker.

So the baseline says the scanner is **accurate about what it tests, and honest about what it
doesn't**. On a realistic API it tests too little. The obvious way to improve coverage is to teach
the scanner crAPI's specific shapes, which risks building a crAPI solver rather than a general tool.
My plan is to add the general features (IDs in query strings, and testing existing objects found
through list endpoints instead of only creating new ones), re-scan, and report both runs side by
side so it's clear which detections came from new features. That follow-up is the next piece of
work.

## What I learned

- **Status codes are claims, not evidence.** Every verdict is based on data actually crossing the
  boundary: a marker coming back, or a change the owner can see.
- **Your own test target can't find your blind spots.** The benchmark passed from the first run.
  The first real API broke the scanner in a way the benchmark never could, and crAPI showed coverage
  gaps that weren't visible on an API designed around the tool's assumptions.
- **"Not tested" is a feature.** The most useful lines in the crAPI report are the ten endpoints it
  couldn't test and why. That's what turns "0 findings" into something you can trust or act on.
- **Ownership isn't in the spec.** The forum false positives aren't a bug in the scanner's logic;
  they're the limit of what can be inferred from an OpenAPI file. Some business context has to come
  from a person.

## Limitations

- IDs are substituted in path parameters only, not query strings or bodies.
- JSON request bodies only, and the marker must go in a top-level text field that the API echoes back.
- If a new object isn't on the first page of a paginated list, that list check reports INVALID.
- Test objects created as the owner aren't cleaned up.
- Tokens must last for the whole scan (no refresh).
- Two users with the same role. Checking whether a normal user can call admin functions (BFLA,
  OWASP API #5) is a different problem.

## Related work

Multi-user authorization testing isn't new. [Autorize](https://github.com/PortSwigger/autorize) and
[AuthMatrix](https://github.com/SecurityInnovation/AuthMatrix) do it in Burp Suite by replaying
traffic you capture by hand, and commercial API scanners cover BOLA too. bola-scanner differs in
being a small, proxy-free CLI built for CI: it works from the spec without recorded traffic,
confirms writes instead of trusting responses, fails the build on invalid tests, and reports its
own coverage.

## Try it

```bash
git clone https://github.com/Breyes05/bola-scanner && cd bola-scanner
(cd vulnerable-app && mvn package) && (cd scanner && mvn package)
java -jar vulnerable-app/target/vulnerable-app-0.1.0.jar &
java -jar scanner/target/bola-scanner.jar --config examples/vulnerable-app.bola.yml --allow-writes
```

Or in GitHub Actions with `uses: Breyes05/bola-scanner@main`, which uploads its findings to the
Security tab as SARIF. Details are in the [README](../README.md).
