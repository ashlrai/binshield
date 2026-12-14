#!/usr/bin/env python3
# Workflow permission diff. Usage: permdiff.py <base> <head>
# The workflow runs this file from the base ref, so an edit to it takes effect
# only after it merges. Reads blobs with git show (immune to .gitattributes
# -diff and NUL bytes), parses YAML, and compares effective authority per job
# against the base: write scopes, pull_request_target and workflow_run
# triggers, and secrets: inherit. It also fails when the change touches a gate
# file, unless the PR carries a Security approval comment naming its exact
# head sha. Prints file names, job names and rule names only, never content.
import json, os, re, subprocess, sys, urllib.request
import yaml

base, head = sys.argv[1], sys.argv[2]
GATE = (".github/workflows/secret-shape.yml", ".github/workflows/permission-diff.yml")
GATE_DIRS = (".github/tests/secret-shape/", ".github/tests/permission-diff/")
APPROVE = "security-gate-ok"
TRUSTED = {"OWNER", "MEMBER", "COLLABORATOR"}

def git(*a):
    return subprocess.run(["git", *a], check=True, capture_output=True).stdout

def files(rev):
    out = git("ls-tree", "-r", "--name-only", "-z", rev, "--", ".github/workflows").decode().split("\0")
    return [f for f in out if f.endswith((".yml", ".yaml"))]

def norm_perm(p):
    if p is None:
        return None
    if isinstance(p, str):
        v = p.strip().lower()
        return {"*"} if v == "write-all" else set()
    if isinstance(p, dict):
        return {str(k).strip().lower() for k, v in p.items() if str(v).strip().lower() == "write"}
    return {"?unparseable"}

def triggers(doc):
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on.lower()}
    if isinstance(on, list):
        return {str(x).lower() for x in on}
    if isinstance(on, dict):
        return {str(k).lower() for k in on}
    return set()

def facts(rev):
    s = set()
    for f in files(rev):
        try:
            doc = yaml.safe_load(git("show", f"{rev}:{f}")) or {}
        except Exception:
            if rev == head:
                s.add((f, "-", "unparseable-yaml"))
            continue
        if not isinstance(doc, dict):
            continue
        for t in triggers(doc) & {"pull_request_target", "workflow_run"}:
            s.add((f, "-", "trigger:" + t))
        wf = norm_perm(doc.get("permissions"))
        for jn, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            jp = norm_perm(job.get("permissions"))
            if jp is None and wf is None:
                # No permissions block at either level: the job gets the
                # repository default token, which may be write.
                eff = {"default-token"}
            else:
                eff = jp if jp is not None else wf
            for sc in eff:
                s.add((f, jn, "write:" + sc))
            if str(job.get("secrets", "")).lower() == "inherit":
                s.add((f, jn, "secrets-inherit:" + str(job.get("uses"))))
    return s

def api(path):
    url = os.environ.get("GITHUB_API_URL", "https://api.github.com") + path
    req = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)

def gate_touched():
    out = git("diff", "--name-only", "--no-renames", "-z", base, head).decode().split("\0")
    return sorted(f for f in out if f and (f in GATE or f.startswith(GATE_DIRS)))

def resolve_pr():
    """Return (number, approved head sha) for the change under test, or raise."""
    repo = os.environ["GITHUB_REPOSITORY"]
    event = os.environ.get("EVENT_NAME", "")
    if event == "pull_request":
        return int(os.environ["PR_NUMBER"]), head
    if event == "merge_group":
        m = re.search(r"/pr-([1-9][0-9]*)-[0-9a-f]{40}$", os.environ.get("QUEUE_REF", ""))
        if not m:
            raise RuntimeError("merge queue ref names no PR")
        n = int(m.group(1))
    elif event == "push":
        prs = [p for p in api(f"/repos/{repo}/commits/{head}/pulls") if p.get("merge_commit_sha") == head]
        if len(prs) != 1:
            raise RuntimeError("push commit maps to no single merged PR")
        n = prs[0]["number"]
    else:
        raise RuntimeError("event " + event + " has no gate-file exception path")
    sha = api(f"/repos/{repo}/pulls/{n}")["head"]["sha"]
    # The approved content must be exactly what lands: the gate files at this
    # event's head must match the PR head byte for byte.
    git("fetch", "--no-tags", "-q", "origin", f"refs/pull/{n}/head")
    if subprocess.run(["git", "diff", "--quiet", "--no-renames", sha, head, "--", *GATE, *GATE_DIRS]).returncode != 0:
        raise RuntimeError(f"gate files differ from PR #{n} head")
    return n, sha

def approved(n, sha):
    repo = os.environ["GITHUB_REPOSITORY"]
    pat = re.compile(r"^[ 	]*" + APPROVE + r"[ 	]+" + sha + r"[ 	]*$", re.M)
    page = 1
    while True:
        batch = api(f"/repos/{repo}/issues/{n}/comments?per_page=100&page={page}")
        for c in batch:
            if c.get("author_association") in TRUSTED and pat.search(c.get("body") or ""):
                return c["user"]["login"]
        if len(batch) < 100:
            return None
        page += 1

bad = 0
new = sorted(facts(head) - facts(base))
for f, j, w in new:
    print(f"::error file={f}::widened authority: job={j} {w}")
bad += len(new)
print(f"permission diff: {len(new)} widening(s)")

if os.environ.get("PERMDIFF_BOOTSTRAP") != "1":
    touched = gate_touched()
    if touched:
        try:
            n, sha = resolve_pr()
            who = approved(n, sha)
        except Exception as e:
            n, sha, who = None, None, None
            print(f"::error::gate-file exception lookup failed closed: {type(e).__name__}: {e}")
        if who:
            print(f"gate files touched ({len(touched)}), approved for PR #{n} head {sha} by a comment from {who}")
        else:
            for f in touched:
                print(f"::error file={f}::gate file changed without a Security approval comment for the exact head sha")
            print(f"gate-file edit needs a PR comment line '{APPROVE} <full head sha>' from a trusted author, then a re-run")
            bad += 1
    else:
        print("gate files: untouched")
sys.exit(1 if bad else 0)
