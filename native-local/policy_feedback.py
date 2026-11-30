#!/usr/bin/env python3
"""Policy feedback workflow (thin, stdlib only).

Does NOT parse YAML/CEL and never calls a model. Every rule validation is done
by the original Beacon CLI passed in via --beacon, invoked as:
    <beacon> rules lint <rules-dir>
(exit code 0 == valid; anything else == rejected).  Adjust LINT_ARGS if the
real CLI spells it differently.

Store layout (all under --store, absolute):
    repo/                 dedicated git repo, tracks only rules/ and review.json
    proposals/<UUID>/     rules/ (frozen candidate) + proposal.json
    releases/<SHA>/       immutable `git archive` snapshot of that commit
    CURRENT               text file with the active commit SHA (atomic replace)
    .lock                 flock target for every write operation

A provider should read CURRENT once per request and then use
releases/<SHA>/rules.

Crash-recovery limits (no journal is kept):
  * A crash after the git commit but before CURRENT is replaced leaves repo
    HEAD ahead of CURRENT (and possibly an unreferenced releases/<SHA>).  The
    next write command resets the repo to CURRENT (the unpublished commit stays
    only in git reflog) and reports `recovered_from`.  CURRENT is never moved
    by that recovery.
  * A crash after CURRENT is replaced but before the proposal is marked
    approved is reconciled from the published review record on approve retry.
  * Interrupted proposals/ or releases/.tmp-* temp dirs may be left behind
    and are safe to delete by hand.
  * fsync/atomic replace are best effort on the local filesystem only.
"""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid

LINT_ARGS = ["rules", "lint"]
MAX_FILE = 1024 * 1024
MAX_TOTAL = 10 * 1024 * 1024
MAX_FILES = 2000
MAX_DEPTH = 20
MAX_TEXT = 4000
MAX_DIFF = 2 * 1024 * 1024
EXTS = (".yaml", ".yml")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{4,64}$")
DECISIONS = ("allow-class", "keep-block", "allow-branch")


class Fail(Exception):
    def __init__(self, code, message, exit_code=1, **extra):
        super().__init__(message)
        self.code, self.message, self.exit_code, self.extra = code, message, exit_code, extra


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# ---------------------------------------------------------------- fs helpers
def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, data):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        fsync_dir(d)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def atomic_json(path, obj):
    atomic_write(path, (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"))


def rmtree_force(path):
    def onerr(func, p, _exc):
        with contextlib.suppress(OSError):
            os.chmod(os.path.dirname(p), 0o755)
            os.chmod(p, 0o755)
            func(p)
    if os.path.lexists(path):
        shutil.rmtree(path, onerror=onerr)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def collect_files(root):
    """Return {relpath: bytes} for a rules dir; strict validation."""
    try:
        st = os.lstat(root)
    except OSError as e:
        raise Fail("bad_rules_dir", f"cannot stat rules dir: {e}")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise Fail("bad_rules_dir", "rules path must be a real directory (not a symlink)")
    out, total = {}, 0
    stack = [(root, "", 0)]
    while stack:
        cur, rel, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise Fail("too_deep", "rules directory nesting too deep")
        try:
            entries = sorted(os.scandir(cur), key=lambda e: e.name)
        except OSError as e:
            raise Fail("read_error", f"cannot list {rel or '.'}: {e}")
        for ent in entries:
            r = f"{rel}/{ent.name}" if rel else ent.name
            if ent.name in ("", ".", "..") or "\\" in ent.name or "\0" in ent.name:
                raise Fail("path_escape", f"illegal file name: {r!r}")
            mode = ent.stat(follow_symlinks=False).st_mode
            if stat.S_ISLNK(mode):
                raise Fail("symlink_rejected", f"symlink not allowed: {r}")
            if stat.S_ISDIR(mode):
                stack.append((ent.path, r, depth + 1))
                continue
            if not stat.S_ISREG(mode):
                raise Fail("special_file_rejected", f"special file not allowed: {r}")
            if not ent.name.lower().endswith(EXTS):
                raise Fail("unsupported_file", f"only .yaml/.yml files are allowed: {r}")
            if len(out) >= MAX_FILES:
                raise Fail("too_many_files", f"more than {MAX_FILES} files")
            try:
                fd = os.open(ent.path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
            except OSError as e:
                raise Fail("read_error", f"cannot open {r}: {e}")
            with os.fdopen(fd, "rb") as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise Fail("special_file_rejected", f"special file not allowed: {r}")
                data = f.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                raise Fail("file_too_large", f"file exceeds 1 MiB: {r}")
            total += len(data)
            if total > MAX_TOTAL:
                raise Fail("total_too_large", "rules exceed 10 MiB total")
            out[r] = data
    if not out:
        raise Fail("empty_rules", "rules directory contains no yaml files")
    return out


def write_files(dest, files):
    for rel, data in files.items():
        p = os.path.join(dest, *rel.split("/"))
        if os.path.commonpath([dest, os.path.abspath(p)]) != dest:
            raise Fail("path_escape", f"path escape: {rel}")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())


def hashes(files):
    return {k: sha256(v) for k, v in sorted(files.items())}


def compute_digest(pid, base, decision, reason, source_event, files_hash):
    obj = {"id": pid, "base": base, "decision": decision, "reason": reason,
           "source_event": source_event, "files": files_hash}
    return sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


# ------------------------------------------------------------------- running
def clean_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    return env


GIT_PREFIX = ["git", "-c", "user.name=beacon-feedback", "-c", "user.email=beacon-feedback@localhost.invalid",
              "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.devnull,
              "-c", "core.autocrlf=false", "-c", "core.safecrlf=false"]


def git(args, cwd, ok=(0,), text=True):
    try:
        p = subprocess.run(GIT_PREFIX + list(args), cwd=cwd, env=clean_env(), capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        raise Fail("git_error", f"git failed to run: {e}")
    if p.returncode not in ok:
        raise Fail("git_error", f"git {args[0]} failed (rc={p.returncode})",
                   stderr=p.stderr.decode("utf-8", "replace")[-MAX_TEXT:])
    return p.stdout.decode("utf-8", "replace") if text else p.stdout


def lint(beacon, rules_dir):
    try:
        env = dict(os.environ, BEACON_TELEMETRY="0", DO_NOT_TRACK="1", BEACON_INTEL="0")
        p = subprocess.run([beacon] + LINT_ARGS + [rules_dir], capture_output=True, timeout=300,
                           stdin=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.SubprocessError) as e:
        raise Fail("lint_unavailable", f"cannot run beacon lint: {e}")
    res = {"returncode": p.returncode,
           "stdout": p.stdout.decode("utf-8", "replace")[-MAX_TEXT:],
           "stderr": p.stderr.decode("utf-8", "replace")[-MAX_TEXT:]}
    if p.returncode != 0:
        raise Fail("lint_failed", "beacon rules lint rejected the rules", lint=res)
    return res


# ------------------------------------------------------------------- context
class Ctx:
    def __init__(self, store, beacon):
        self.store, self.beacon = store, beacon
        self.repo = os.path.join(store, "repo")
        self.proposals = os.path.join(store, "proposals")
        self.releases = os.path.join(store, "releases")
        self.current_path = os.path.join(store, "CURRENT")

    def current(self):
        try:
            with open(self.current_path, "r", encoding="ascii") as f:
                sha = f.read().strip()
        except (OSError, UnicodeError):
            raise Fail("not_initialized", "store has no valid CURRENT; run init first")
        if not SHA_RE.match(sha):
            raise Fail("bad_current", "CURRENT does not contain a valid commit SHA")
        return sha

    def release(self, sha):
        return os.path.join(self.releases, sha)

    def pdir(self, pid):
        try:
            if str(uuid.UUID(pid)) != pid:
                raise ValueError
        except ValueError:
            raise Fail("bad_id", "proposal id must be a canonical lowercase UUID")
        return os.path.join(self.proposals, pid)

    def load(self, pid):
        d = self.pdir(pid)
        try:
            with open(os.path.join(d, "proposal.json"), "r", encoding="utf-8") as f:
                return d, json.load(f)
        except (OSError, ValueError):
            raise Fail("not_found", "proposal not found or unreadable")

    @contextlib.contextmanager
    def lock(self, exclusive=True):
        os.makedirs(self.store, mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(self.store, ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        finally:
            os.close(fd)

    def reset_repo(self, sha):
        git(["reset", "-q", "--hard", sha], self.repo)
        git(["clean", "-fdq"], self.repo)

    def recover(self):
        """Realign repo with CURRENT (see crash-recovery notes)."""
        cur = self.current()
        if not os.path.isdir(os.path.join(self.repo, ".git")):
            raise Fail("not_initialized", "store repo missing")
        head = git(["rev-parse", "--verify", "HEAD"], self.repo).strip()
        self.reset_repo(cur)
        return {"recovered_from": head} if head != cur else {}

    # ---- release export
    def export_release(self, sha):
        """git archive -> releases/<sha> (immutable). Returns {path: sha256} of whole snapshot."""
        data = git(["archive", "--format=tar", sha], self.repo, text=False)
        os.makedirs(self.releases, exist_ok=True)
        tmp = tempfile.mkdtemp(dir=self.releases, prefix=".tmp-")
        snap = {}
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                for m in tf:
                    n = m.name.rstrip("/")
                    if n.startswith("/") or ".." in n.split("/"):
                        raise Fail("export_failed", f"unsafe path in archive: {n}")
                    if m.isdir():
                        os.makedirs(os.path.join(tmp, n), exist_ok=True)
                    elif m.isreg():
                        body = tf.extractfile(m).read()
                        write_files(tmp, {n: body})
                        snap[n] = sha256(body)
                    else:
                        raise Fail("export_failed", f"unsupported archive member: {n}")
            final = self.release(sha)
            if os.path.exists(final):
                if snapshot(final) != snap:
                    raise Fail("release_mismatch", "existing release differs from git commit")
                rmtree_force(tmp)
                return snap, False
            os.rename(tmp, final)
            fsync_dir(self.releases)
            for dp, dns, fns in os.walk(final, topdown=False):
                for fn in fns:
                    os.chmod(os.path.join(dp, fn), 0o444)
                os.chmod(dp, 0o555)
            return snap, True
        except BaseException:
            rmtree_force(tmp)
            raise

    def verify_release(self, sha, expected_rules):
        rdir = os.path.join(self.release(sha), "rules")
        got = collect_files(rdir)
        if hashes(got) != hashes(expected_rules):
            raise Fail("release_mismatch", "release rules differ from expected rules")
        lint(self.beacon, rdir)

    def publish(self, sha):
        if not os.path.isdir(self.release(sha)):
            raise Fail("publish_failed", "release missing; refusing to update CURRENT")
        atomic_write(self.current_path, (sha + "\n").encode("ascii"))

    # ---- git commit of a rules tree
    def commit_rules(self, files, review, subject):
        rules = os.path.join(self.repo, "rules")
        rmtree_force(rules)
        write_files(self.repo, {"rules/" + k: v for k, v in files.items()})
        atomic_json(os.path.join(self.repo, "review.json"), review)
        git(["add", "-A", "--", "rules", "review.json"], self.repo)
        git(["commit", "-q", "--no-verify", "--no-gpg-sign", "-m", subject], self.repo)
        return git(["rev-parse", "--verify", "HEAD"], self.repo).strip()

    def release_and_publish(self, sha, files):
        """Export, verify, then publish. Returns True if release dir newly created."""
        _, created = self.export_release(sha)
        try:
            self.verify_release(sha, files)
            self.publish(sha)
        except BaseException:
            try:
                published = self.current() == sha
            except Fail:
                published = False
            if created and not published:
                rmtree_force(self.release(sha))
            raise


def snapshot(root):
    out = {}
    for dp, _d, fns in os.walk(root):
        for fn in fns:
            p = os.path.join(dp, fn)
            with open(p, "rb") as f:
                out[os.path.relpath(p, root).replace(os.sep, "/")] = sha256(f.read())
    return out


# ------------------------------------------------------------------ commands
def text_arg(name, v):
    if not isinstance(v, str) or not v.strip():
        raise Fail("bad_argument", f"{name} must be non-empty")
    if len(v) > MAX_TEXT:
        raise Fail("bad_argument", f"{name} longer than {MAX_TEXT} characters")
    return v


def cmd_init(ctx, a):
    files = collect_files(a.rules)
    with ctx.lock():
        if os.path.exists(ctx.current_path) or os.path.exists(ctx.repo):
            raise Fail("already_initialized", "store already initialized")
        sha = None
        try:
            os.makedirs(ctx.repo)
            git(["init", "-q"], ctx.repo)
            git(["symbolic-ref", "HEAD", "refs/heads/main"], ctx.repo)
            write_files(os.path.join(ctx.repo), {"rules/" + k: v for k, v in files.items()})
            lint_res = lint(ctx.beacon, os.path.join(ctx.repo, "rules"))
            rules = os.path.join(ctx.repo, "rules")
            rmtree_force(rules)
            review = {"schema": 1, "type": "init", "actor": "init", "time": now(), "files": hashes(files)}
            sha = ctx.commit_rules(files, review, "init rules")
            os.makedirs(ctx.proposals, exist_ok=True)
            ctx.release_and_publish(sha, files)
        except BaseException:
            if sha:
                rmtree_force(ctx.release(sha))
            rmtree_force(ctx.repo)
            with contextlib.suppress(OSError):
                os.unlink(ctx.current_path)
            raise
    return {"ok": True, "current": sha, "files": len(files), "lint": lint_res}


def cmd_propose(ctx, a):
    reason = text_arg("--reason", a.reason)
    source = text_arg("--source-event", a.source_event)
    with ctx.lock():
        key = getattr(a, "idempotency_key", None)
        if key is not None and not re.fullmatch("[0-9a-f]{64}", key):
            raise Fail("bad_argument", "idempotency key must be 64 lowercase hex characters")
        pid = str(uuid.uuid5(uuid.NAMESPACE_URL, "beacon-proposal:" + key)) if key else str(uuid.uuid4())
        d = ctx.pdir(pid)
        if key and os.path.lexists(d):
            if os.path.islink(d) or not os.path.isdir(d):
                raise Fail("unsafe_path", "proposal directory is not an ordinary directory")
            if os.path.lexists(os.path.join(d, "proposal.json")):
                if os.path.islink(os.path.join(d, "proposal.json")):
                    raise Fail("unsafe_path", "proposal metadata must not be a symlink")
                _, existing = ctx.load(pid)
                if any(existing.get(k) != v for k, v in {"idempotency_key": key, "source_event": source,
                        "decision": a.decision, "reason": reason}.items()):
                    raise Fail("idempotency_conflict", "key already belongs to a different proposal request")
                old_files, intact = frozen(ctx, d, existing)
                if not intact or existing.get("id") != pid or compute_digest(pid, existing["base"], existing["decision"],
                        existing["reason"], existing["source_event"], hashes(old_files)) != existing.get("digest"):
                    raise Fail("files_modified", "existing idempotent proposal is not intact")
                return {"ok": True, "proposal": existing, "deduplicated": True}
            # No metadata was committed: this deterministic directory is an incomplete attempt.
            collect_files(os.path.join(d, "rules")) if os.path.exists(os.path.join(d, "rules")) else None
            rmtree_force(d)
        base = ctx.current()
        if getattr(a, "expected_base", None) and a.expected_base != base:
            raise Fail("base_stale", "model draft was based on an older active version; draft again")
        files = collect_files(a.rules)
        base_files = collect_files(os.path.join(ctx.release(base), "rules"))
        if getattr(a, "require_unchanged", False) and (a.decision != "keep-block" or hashes(files) != hashes(base_files)):
            raise Fail("rules_changed", "automatic keep-block proposals must preserve current rules exactly")
        if hashes(files) == hashes(base_files) and a.decision != "keep-block":
            raise Fail("no_change", "candidate rules are identical to the current rules")
        os.makedirs(ctx.proposals, exist_ok=True)
        created_directory = False
        try:
            os.mkdir(d)
            created_directory = True
            write_files(d, {"rules/" + k: v for k, v in files.items()})
            lint_res = lint(ctx.beacon, os.path.join(d, "rules"))
            fh = hashes(files)
            prop = {"schema": 1, "id": pid, "status": "pending", "base": base, "decision": a.decision,
                    "reason": reason, "source_event": source, "files": fh, "created_at": now(),
                    "digest": compute_digest(pid, base, a.decision, reason, source, fh),
                    "lint": lint_res}
            if key:
                prop["idempotency_key"] = key
            atomic_json(os.path.join(d, "proposal.json"), prop)
        except BaseException:
            if created_directory:
                rmtree_force(d)
            raise
    return {"ok": True, "proposal": prop}


def frozen(ctx, d, prop):
    files = collect_files(os.path.join(d, "rules"))
    return files, hashes(files) == prop.get("files")


def cmd_review(ctx, a):
    with ctx.lock(exclusive=False):
        d, prop = ctx.load(a.id)
        cur = ctx.current()
        files, intact = frozen(ctx, d, prop)
        base_dir = os.path.join(ctx.release(prop["base"]), "rules")
        base_files = collect_files(base_dir)
        bh, fh = hashes(base_files), hashes(files)
        rb = os.path.relpath(base_dir, ctx.store)
        rp = os.path.relpath(os.path.join(d, "rules"), ctx.store)
        out = git(["diff", "--no-index", "--no-color", "--no-ext-diff", "--", rb, rp],
                  ctx.store, ok=(0, 1), text=False)
        trunc = len(out) > MAX_DIFF
        return {"ok": True, "metadata": prop, "digest": prop["digest"],
                "base_is_current": prop["base"] == cur, "current": cur, "files_intact": intact,
                "changes": {"added": sorted(set(fh) - set(bh)), "removed": sorted(set(bh) - set(fh)),
                            "modified": sorted(k for k in fh if k in bh and fh[k] != bh[k])},
                "diff": out[:MAX_DIFF].decode("utf-8", "replace"), "diff_truncated": trunc}


def cmd_approve(ctx, a):
    actor = text_arg("--actor", a.actor)
    if not HEX_RE.match(a.digest):
        raise Fail("bad_argument", "--digest must be hex")
    with ctx.lock():
        rec = ctx.recover()
        d, prop = ctx.load(a.id)
        if not hmac.compare_digest(a.digest.lower(), str(prop.get("digest", ""))):
            raise Fail("digest_mismatch", "digest does not match proposal")
        current = ctx.current()
        with open(os.path.join(ctx.release(current), "review.json"), encoding="utf-8") as f:
            published = json.load(f)
        if (prop.get("status") == "pending" and published.get("type") == "approve"
                and published.get("proposal") == prop["id"] and published.get("digest") == prop["digest"]
                and published.get("files") == prop.get("files")):
            prop.update(status="approved", approved_by=published["actor"],
                        approved_at=published["time"], commit=current)
            atomic_json(os.path.join(d, "proposal.json"), prop)
        if prop.get("status") == "approved":
            return dict({"ok": True, "already_approved": True, "current": current,
                         "proposal": prop, "active": prop.get("commit") == current}, **rec)
        if prop.get("status") != "pending":
            raise Fail("not_pending", f"proposal status is {prop.get('status')!r}")
        files, intact = frozen(ctx, d, prop)
        redo = compute_digest(prop["id"], prop["base"], prop["decision"], prop["reason"],
                              prop["source_event"], hashes(files))
        if not intact or redo != prop["digest"]:
            raise Fail("files_modified", "frozen rule files changed since propose")
        base = prop["base"]
        if base != ctx.current():
            raise Fail("base_stale", "base is no longer CURRENT; propose again")
        lint(ctx.beacon, os.path.join(d, "rules"))
        review = {"schema": 1, "type": "approve", "actor": actor, "proposal": prop["id"], "base": base,
                  "decision": prop["decision"], "reason": prop["reason"],
                  "source_event": prop["source_event"], "digest": prop["digest"],
                  "files": hashes(files), "time": now()}
        sha = None
        try:
            sha = ctx.commit_rules(files, review, f"approve {prop['id']} ({prop['decision']})")
            ctx.release_and_publish(sha, files)
        except BaseException:
            with contextlib.suppress(Exception):
                ctx.reset_repo(base)
            raise
        prop.update(status="approved", approved_by=actor, approved_at=now(), commit=sha)
        atomic_json(os.path.join(d, "proposal.json"), prop)
    return dict({"ok": True, "current": sha, "release": ctx.release(sha), "proposal": prop}, **rec)


def cmd_reject(ctx, a):
    actor = text_arg("--actor", a.actor)
    with ctx.lock():
        d, prop = ctx.load(a.id)
        if prop.get("status") != "pending":
            raise Fail("not_pending", f"proposal status is {prop.get('status')!r}")
        prop.update(status="rejected", rejected_by=actor, rejected_at=now())
        atomic_json(os.path.join(d, "proposal.json"), prop)
    return {"ok": True, "current": ctx.current(), "proposal": prop}


def cmd_list(ctx, a):
    with ctx.lock(exclusive=False):
        current = ctx.current()
        items = []
        if os.path.isdir(ctx.proposals):
            for name in sorted(os.listdir(ctx.proposals)):
                try:
                    d = ctx.pdir(name)
                except Fail:
                    continue
                if os.path.islink(d) or os.path.islink(os.path.join(d, "proposal.json")):
                    raise Fail("unsafe_path", "proposal metadata cannot be a symlink")
                if not os.path.isfile(os.path.join(d, "proposal.json")):
                    continue
                _, prop = ctx.load(name)
                items.append(dict(prop, base_is_current=prop.get("base") == current))
        return {"ok": True, "current": current, "proposals": items}


def cmd_history(ctx, a):
    with ctx.lock(exclusive=False):
        cur = ctx.current()
        raw = git(["log", "--first-parent", "--format=%H%x1f%cI%x1f%s", cur], ctx.repo)
        items = []
        for line in raw.splitlines():
            sha, when, subj = line.split("\x1f", 2)
            rv = git(["show", f"{sha}:review.json"], ctx.repo, ok=(0, 128))
            try:
                review = json.loads(rv)
            except ValueError:
                review = None
            items.append({"sha": sha, "time": when, "subject": subj, "review": review,
                          "is_current": sha == cur, "release_exists": os.path.isdir(ctx.release(sha))})
    return {"ok": True, "current": cur, "history": items}


def cmd_rollback(ctx, a):
    actor = text_arg("--actor", a.actor)
    if a.sha != a.confirm:
        raise Fail("confirm_mismatch", "--confirm must equal the SHA argument")
    if not HEX_RE.match(a.sha):
        raise Fail("bad_argument", "SHA must be hex")
    with ctx.lock():
        rec = ctx.recover()
        cur = ctx.current()
        r = subprocess.run(GIT_PREFIX + ["rev-parse", "--verify", "--quiet", a.sha.lower() + "^{commit}"],
                           cwd=ctx.repo, env=clean_env(), capture_output=True)
        target = r.stdout.decode().strip()
        if r.returncode != 0 or not SHA_RE.match(target):
            raise Fail("unknown_commit", "SHA is not a known commit")
        anc = subprocess.run(GIT_PREFIX + ["merge-base", "--is-ancestor", target, cur], cwd=ctx.repo,
                             env=clean_env(), capture_output=True)
        if anc.returncode != 0:
            raise Fail("unknown_commit", "commit is not in CURRENT's history")
        if target == cur:
            raise Fail("noop", "target is already CURRENT")
        # make sure the old release exists and is sound (export verifies against git if present)
        _, created_old = ctx.export_release(target)
        try:
            old_files = collect_files(os.path.join(ctx.release(target), "rules"))
            ctx.verify_release(target, old_files)
        except BaseException:
            if created_old:
                rmtree_force(ctx.release(target))
            raise
        review = {"schema": 1, "type": "rollback", "actor": actor, "from": cur, "to": target,
                  "files": hashes(old_files), "time": now()}
        sha = None
        try:
            sha = ctx.commit_rules(old_files, review, f"rollback to {target}")
            ctx.release_and_publish(sha, old_files)
        except BaseException:
            with contextlib.suppress(Exception):
                ctx.reset_repo(cur)
            raise
    return dict({"ok": True, "current": sha, "rolled_back_to": target, "previous": cur,
                 "release": ctx.release(sha)}, **rec)


# ---------------------------------------------------------------------- main
class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Fail("usage", message, exit_code=2)


def build():
    p = Parser(description="Beacon policy feedback workflow")
    p.add_argument("--store", required=True, help="absolute store directory")
    p.add_argument("--beacon", required=True, help="absolute path of original beacon CLI")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=Parser)
    s = sub.add_parser("init"); s.add_argument("--rules", required=True)
    s = sub.add_parser("propose"); s.add_argument("--rules", required=True)
    s.add_argument("--idempotency-key")
    s.add_argument("--require-unchanged", action="store_true")
    s.add_argument("--expected-base", help="reject a candidate generated from a different active version")
    s.add_argument("--decision", required=True, choices=DECISIONS)
    s.add_argument("--reason", required=True); s.add_argument("--source-event", required=True)
    s = sub.add_parser("review"); s.add_argument("id")
    s = sub.add_parser("approve"); s.add_argument("id")
    s.add_argument("--digest", required=True); s.add_argument("--actor", required=True)
    s = sub.add_parser("reject"); s.add_argument("id"); s.add_argument("--actor", required=True)
    sub.add_parser("list")
    sub.add_parser("history")
    s = sub.add_parser("rollback"); s.add_argument("sha")
    s.add_argument("--actor", required=True); s.add_argument("--confirm", required=True)
    return p


COMMANDS = {"init": cmd_init, "propose": cmd_propose, "review": cmd_review, "approve": cmd_approve,
            "reject": cmd_reject, "list": cmd_list, "history": cmd_history, "rollback": cmd_rollback}


def run(argv):
    a = build().parse_args(argv)
    if not os.path.isabs(a.store):
        raise Fail("bad_argument", "--store must be an absolute path", exit_code=2)
    if not os.path.isabs(a.beacon) or not os.path.isfile(a.beacon) or not os.access(a.beacon, os.X_OK):
        raise Fail("bad_argument", "--beacon must be an absolute path to an executable file", exit_code=2)
    ctx = Ctx(os.path.normpath(a.store), a.beacon)
    if a.cmd != "init" and not os.path.exists(ctx.current_path):
        raise Fail("not_initialized", "store is not initialized; run init first")
    return COMMANDS[a.cmd](ctx, a)


def main(argv=None):
    try:
        out, code = run(sys.argv[1:] if argv is None else argv), 0
    except Fail as e:
        out = {"ok": False, "error": dict({"code": e.code, "message": e.message}, **e.extra)}
        code = e.exit_code
    except SystemExit:
        raise
    except Exception as e:  # unexpected: never report as success
        out, code = {"ok": False, "error": {"code": "internal_error", "message": f"{type(e).__name__}: {e}"}}, 1
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
