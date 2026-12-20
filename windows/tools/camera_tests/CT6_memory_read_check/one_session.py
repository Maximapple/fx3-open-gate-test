"""All the steps of a run in ONE service session (2026-11-29): each pinned library in turn, each through the runner's own
checks (ct6_level1_run.py, pointed at this camera by fx3_run.py), each result saved and removed before the next; it stops
at the first step that is not done. An apply starts with this kit's read-only check in the same session: nothing is
written unless it says VERDICT READY. Before the camera, the whole plan runs on the simulated camera. Used by
fx3_apply.py unless --replug (the old way: one USB session per step, with a replug in between).
"""
import contextlib
import io
import os
import sys
import time


# ------------------------------------------------------------------ adapters

class DesignAdapter:
    """A7 IV / A7C II: a step is (level, design, sha256, facts_key, what)."""

    def __init__(self, R, c, soft=(), name="one_session"):
        self.R, self.c, self.soft, self.name = R, c, set(soft), name

    def key(self, step):
        return step[1]

    def what(self, step):
        return step[4]

    def prepare(self, step):
        """The runner's globals for this step; returns the pinned library's bytes (or stops)."""
        R = self.R
        level, design, sha = step[:3]
        if design not in R.DESIGN_LIBS or level not in R.DESIGN_LIBS[design]:
            raise SystemExit("%s has no pinned level %d build in this kit. Nothing was sent." % (design, level))
        name, pin = R.DESIGN_LIBS[design][level]
        if pin != sha:
            raise SystemExit("%s level %d: the apply's pin %s... is not the runner's %s.... Nothing was sent." % (design, level, sha[:16], pin[:16]))
        R.LEVEL, R.DESIGN, R.LIB, R.LIB_SHA256 = level, design, R.HERE / "helper" / name, pin
        os.environ["CT6_DESIGN"] = design
        for mod in ("emu_built", "emu_pb"):                   # the PC's emulated helper reads CT6_DESIGN when imported: fresh per step
            sys.modules.pop(mod, None)
        return R.library()

    def judge(self, step, facts):
        """(ok, text, hard) as the apply's outcome() reads a session."""
        if not facts.get("complete"):
            return False, "the camera gave no complete result", False
        f = facts.get(step[3]) or {}
        if f.get("undo_incomplete"):
            return False, "A STEP FAILED AND ITS UNDO DID NOT COMPLETE", True
        if f.get("done"):
            return True, "done", False
        if f.get("nothing_to_do"):
            return True, "already in place, nothing to do", False
        why = "; ".join((f.get("refused") or []) + (f.get("problems") or [])) or "see the lines above"
        return False, ("a step failed and was put back: " if f.get("undone") else "not done: ") + why, False

    def report(self, session, facts, step):
        pass

    def make_sim(self, step, lib, files=None, fault=None):
        return self.R.make_sim(lib, files, fault)

    def pin(self, step):
        return step[2]

    def offline_checks(self, step, lib):
        self.R.refusals(lib)
        list(self.R.selftest(lib))


class KitAdapter:
    """The A7S III-family kits: a step is a key of <kit>_run.WRITE_STEPS, or "check" (the kit's read-only check)."""

    def __init__(self, R, c, F, soft=(), also_ok=(), check_ok=None, name="one_session"):
        """F: the kit's <kit>_run module. also_ok: (step, outcome) pairs the kit's apply accepts too (ZV-E1: ("L14", "NOTHING WRITTEN")).
        check_ok(facts) -> (ok, text): how this kit's apply reads its read-only check as READY."""
        self.R, self.c, self.F, self.soft, self.also_ok, self.name = R, c, F, set(soft), set(also_ok), name
        self.check_ok = check_ok

    def key(self, step):
        return step

    def what(self, step):
        if step in self.F.WRITE_STEPS:
            return self.F.WRITE_STEPS[step][2]
        return "the read-only check: identity and every site stock or target; nothing written"

    def prepare(self, step):
        return self.F.use(step)

    def judge(self, step, facts):
        s3 = facts.get("s3") or {}
        if step not in self.F.WRITE_STEPS:                # the read-only check: nothing is written unless it says READY
            if self.check_ok:
                ok, text = self.check_ok(facts)
            else:
                ok, text = bool(facts.get("header_ok") and s3.get("ready")), s3.get("verdict", "no verdict")
            return ok, text, False
        outcome = s3.get("outcome", "UNKNOWN")
        if outcome == "UNDO INCOMPLETE":
            return False, "A STEP FAILED AND ITS UNDO DID NOT COMPLETE", True
        if s3.get("ok") or (step, outcome) in self.also_ok:
            return True, outcome, False
        return False, outcome, False

    def report(self, session, facts, step):
        rep = getattr(self.F, "report", None)
        if rep is not None:
            rep(session, facts, step)

    def make_sim(self, step, lib, files=None, fault=None):
        return self.F.make_sim(lib, files, fault)

    def pin(self, step):
        pins = getattr(self.F, "PINS", {})
        return (pins.get(step) or self.F.WRITE_STEPS.get(step) or (None, None))[1]

    def offline_checks(self, step, lib):
        self.R.refusals(lib)
        sel = getattr(self.F, "selftest", None)
        if sel is not None:
            sel(lib)


# ------------------------------------------------------------------ the session

class StepSession:
    """One step's view of the session: its own results; its files saved with the step's name in front (never overwritten)."""

    def __init__(self, parent, step):
        self.parent, self.step, self.results = parent, step, {}

    def log(self, kind, **fields):
        return self.parent.log(kind, step=self.step, **fields)

    def say(self, text):
        self.parent.say(text)

    def save_bytes(self, name, data):
        return self.parent.save_bytes("%s_%s" % (self.step, name), data)

    def save_json(self, name, obj):
        return self.parent.save_json("%s_%s" % (self.step, name), obj)


def point_at(R, lib, sim=None):
    """The session's one guard (and the simulated camera's rules, offline) for this step's library only."""
    rules = R.rules(lib)
    g = R.GUARDS[-1]
    g.rules, g._big, g.writes = rules, len(lib) + 7, 0
    g.allow_result_delete = False
    if sim is not None:
        sim.rules = rules


def body(session, camera, plan, libs, ad, sim=None, first_clear=None, judge=None):
    """The whole plan in this one service session. libs: {key: bytes}. judge(step, facts) overrides ad.judge (offline tests)."""
    R, c = ad.R, ad.c
    judge = judge or ad.judge
    rec = session.results["one_session"] = {"plan": [ad.key(s) for s in plan], "steps": [], "done": 0, "soft_refused": [], "stopped_at": None}
    clear = first_clear
    for n, step in enumerate(plan, 1):
        k = ad.key(step)
        lib = libs[k]
        ad.prepare(step)                                  # the runner's globals for this step (WHICH, LEVEL, LIB, check_result ...)
        point_at(R, lib, sim)
        R.CLEAR_SHA = clear
        session.say("")
        session.say("=" * 78)
        session.say("Step %d of %d: %s, %s" % (n, len(plan), k, ad.what(step)))
        ss = StepSession(session, k)
        entry = {"step": k, "what": ad.what(step), "sha256": ad.pin(step), "ok": False, "text": "not run"}
        rec["steps"].append(entry)
        try:
            R.body_run(ss, camera, lib)
        except BaseException:
            rec["stopped_at"] = n
            entry["text"] = "stopped in its session: see the lines above"
            raise
        finally:
            ct6 = ss.results.get("ct6", {})
            entry["ct6"] = ct6
            if ct6.get("result"):
                session.results["ct6"] = ct6               # the newest result left on the RAM disk: the next normal run deletes it by this SHA
                session.results["which"] = k
        facts = ct6.get("result")
        if not facts:
            rec["stopped_at"] = n
            raise c.StopTest("step %d (%s): no result was read%s; the steps after it were not sent"
                             % (n, k, " (the camera may not load a second library in one session: use the replug mode)" if n > 1 else ""))
        for extra in [x for x in facts if x.startswith("_")]:
            facts.pop(extra)
        ad.report(ss, facts, k)
        ok, text, hard = judge(step, facts)
        entry.update(ok=ok, text=text)
        session.say("Step %d of %d: %s" % (n, len(plan), text))
        clear = facts.get("sha256")
        if ok:
            rec["done"] += 1
            continue
        if k in ad.soft and not hard:
            rec["soft_refused"].append(k)
            session.say("(%s may refuse: the session goes on)" % k)
            continue
        rec["stopped_at"] = n
        raise c.StopTest("step %d (%s): %s; the steps after it were not sent" % (n, k, text))
    session.say("")
    session.say("All %d steps in one connection: %s" % (len(plan), " ".join(ad.key(s) for s in plan)))


def libraries(plan, ad):
    """{key: pinned bytes} for the plan (each checked by the adapter), refusing a key planned twice."""
    out = {}
    for step in plan:
        k = ad.key(step)
        if k in out:
            raise SystemExit("%s is planned twice. Nothing was sent." % k)
        out[k] = ad.prepare(step)
    return out


def simulate(plan, libs, ad, files=None, fault=None, judge=None, run_helper=None):
    """The whole plan on the kit's simulated camera; nothing leaves the PC. run_helper(data) -> (result bytes, how) overrides the camera's
    helper for this run (a kit's synthetic READY check, say). Returns (session, sim, stopped)."""
    R, c = ad.R, ad.c
    c.use_pmca()
    session = c.Session("simulated", write=False, test="CT6")
    ad.prepare(plan[0])
    sim = ad.make_sim(plan[0], libs[ad.key(plan[0])], files=files, fault=fault)
    keep = R.run_helper
    stopped = None
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            if run_helper is not None:
                R.run_helper = run_helper
            R.service_session(session, sim, lambda cam: body(session, cam, plan, libs, ad, sim=sim, judge=judge), libs[ad.key(plan[0])])
        except c.StopTest as exc:
            stopped = str(exc)
        finally:
            R.run_helper = keep
    return session, sim, stopped


def flow_judge(ad, sim):
    """For a simulated camera whose helper is canned (no emulator, e.g. on a phone): the canned result holds no facts, so only the flow is
    judged (a complete, well-formed result); with the emulated helper (or a kit's canned DONE text) the adapter's own judge."""
    def j(step, facts):
        if getattr(sim, "how", None) == "canned" and not facts.get("s3"):
            return bool(facts.get("header_ok") and facts.get("complete")), "simulated (canned helper: flow only)", False
        return ad.judge(step, facts)
    return j


def selftest(plan, libs, ad, run_helper=None):
    """The session's own checks on the simulated camera. Returns (passed lines, problems)."""
    R, c = ad.R, ad.c
    good, bad = [], []

    def check(cond, text):
        (good if cond else bad).append(text)

    n = len(plan)
    keys = [ad.key(s) for s in plan]
    sent = lambda s: [e["name"] for e in s.events if e["kind"] == "service_out"]

    def run(**kw):
        # the judge needs the sim object: build it lazily from the run
        holder = {}

        def j(step, facts):
            return (kw.get("judge") or flow_judge(ad, holder["sim"]))(step, facts)
        s, sim, stopped = None, None, None
        R_make = ad.make_sim

        def capture(step, lib, files=None, fault=None):
            holder["sim"] = R_make(step, lib, files=files, fault=fault)
            return holder["sim"]
        ad.make_sim = capture
        try:
            s, sim, stopped = simulate(plan, libs, ad, files=kw.get("files"), fault=kw.get("fault"), judge=j, run_helper=run_helper)
        finally:
            ad.make_sim = R_make
        return s, sim, stopped

    s, sim, stopped = run()
    st = s.results.get("one_session", {})
    check(not stopped and not sim.unexpected and sim.loads == n and sent(s).count("SET_FILE2") == n,
          "normal session: the %d libraries written and loaded once each, in order, nothing off the list (%s helper)%s"
          % (n, getattr(sim, "how", "?"), "" if not stopped else ": " + stopped))
    check(sent(s).count("FILE_DELETE2") == 2 * n - 1, "normal session: each library removed, each earlier result cleared by its SHA (%d deletes)" % (2 * n - 1))
    check(st.get("done") == n and all(e.get("ok") for e in st.get("steps", [])) and len([f for f in s.files if f.endswith("readcheck_result.txt")]) == n,
          "normal session: %d of %d done, one result saved per step under its step's name" % (st.get("done", 0), n))
    if n > 1:
        stop_at = next((i for i in range(1, n) if keys[i] not in ad.soft), None)
        if stop_at is not None:
            fail = lambda step, facts: (False, "refused (test)", False) if ad.key(step) == keys[stop_at] else (True, "done (test)", False)
            s, sim, stopped = run(judge=fail)
            check(bool(stopped) and sent(s).count("SET_FILE2") == stop_at + 1,
                  "a step that is not done (step %d): the session stops there; the %d libraries after it are never sent" % (stop_at + 1, n - stop_at - 1))
        hard = lambda step, facts: (False, "undo incomplete (test)", True) if ad.key(step) == keys[0] else (True, "done (test)", False)
        s, sim, stopped = run(judge=hard)
        check(bool(stopped) and sent(s).count("SET_FILE2") == 1, "an undo that did not complete in step 1: stops, nothing more sent")
        softs = [i for i in range(n) if keys[i] in ad.soft]
        if softs:
            i = softs[0]
            sf = lambda step, facts: (False, "not done: refused (test)", False) if ad.key(step) == keys[i] else (True, "done (test)", False)
            s, sim, stopped = run(judge=sf)
            check(not stopped and sent(s).count("SET_FILE2") == n, "a soft step (%s) refusing cleanly: reported, the session goes on" % keys[i])
    s, sim, stopped = run(files={"/tmp_wbshd/readcheck_result.txt": b"an earlier result, not saved here"})
    check(bool(stopped) and sent(s).count("SET_FILE2") == 0, "a result on the RAM disk that is not one saved here: stops, nothing written")
    s, sim, stopped = run(files={"/tmp/jiritsu/libJit.so": b"someone else's library"})
    check(bool(stopped) and sent(s).count("SET_FILE2") == 0, "a library on the service partition that is none of this kit's: stops, it is left alone")
    s, sim, stopped = run(fault="load")
    check(bool(stopped) and sent(s).count("SET_FILE2") == 1, "the camera cannot load the first library: stops after it")
    s, sim, stopped = run(fault="dead")
    check(bool(stopped) and sent(s).count("SET_FILE2") == 1, "the camera dies during the first write: stops")
    # a unit whose /tmp/jiritsu does not exist (0x10000004 on the first read): the partition is mounted once, every step goes on, and it is unmounted at the end
    s, sim, stopped = run(fault="nomount")
    st = s.results.get("one_session", {})
    names = sent(s)
    check(not stopped and not sim.unexpected and st.get("done") == n and names.count("JIRITSU_MOUNT") == 2 and sim.mount_log == ["0000", "0001"] and not sim.mounted
          and names.index("JIRITSU_MOUNT") < names.index("SET_FILE2") and names[-1] == "JIRITSU_MOUNT",
          "a unit without /tmp/jiritsu: mounted once after the first 0x10000004, all %d steps done, unmounted last (no other extra packet)" % n)
    s, sim, stopped = run(fault="mountfail")
    check(bool(stopped) and "JIRITSU_MOUNT" in stopped and sim.mount_log == ["0000"] and sent(s).count("SET_FILE2") == 0,
          "a unit without /tmp/jiritsu where the mount fails: stops with the mount's status, nothing written, no unmount sent")
    check(sent(run()[0]).count("JIRITSU_MOUNT") == 0, "a unit that has /tmp/jiritsu: no JIRITSU_MOUNT is sent at all")
    # the guard itself: re-pointed at a step's library, it refuses any other bytes and a second write
    lib0 = libs[keys[0]]
    other = lib0[:64] + bytes([lib0[64] ^ 1]) + lib0[65:]
    try:
        c.classify_service_packet(c.PFUNC_ADJUST, b"\x01\x10\x10\x40" + b"\x00\xff\x00" + other, R.rules(lib0))
        check(False, "guard: bytes that are not the step's pinned library are refused")
    except c.GuardRefusal:
        check(True, "guard: bytes that are not the step's pinned library are refused (one bit changed)")
    # the guard's mount rule: only the two forms, and the unmount only after this session's own mount
    rl = R.rules(lib0)
    for form, ok in ((b"\x00\x00", True), (b"\x00\x01", True), (b"\x01\x00", False), (b"\x00", False), (b"\x00\x00\x00", False), (b"", False)):
        try:
            c.classify_service_packet(c.PFUNC_ADJUST, b"\x01\x10\x02\x40" + form, rl)
            good_form = ok
        except c.GuardRefusal:
            good_form = not ok
        check(good_form, "guard: JIRITSU_MOUNT payload %s is %s" % (form.hex() or "(empty)", "allowed" if ok else "refused"))
    g = R.Guard.__new__(R.Guard)
    g.mounted, g.rules = False, rl
    try:
        R.Guard.send(g, c.PFUNC_ADJUST, b"\x01\x10\x02\x40\x00\x01")
        check(False, "guard: an unmount without this session's mount is refused")
    except c.GuardRefusal:
        check(True, "guard: an unmount without this session's own mount is refused")
    g.mounted = True
    try:
        R.Guard.send(g, c.PFUNC_ADJUST, b"\x01\x10\x02\x40\x00\x00")
        check(False, "guard: a second mount is refused")
    except c.GuardRefusal:
        check(True, "guard: a second mount in one session is refused")
    return good, bad


def known_libs(plan, ad):
    """This plan's libraries by SHA-256, for the runner's leftover rule (a library of this kit left on the service partition by a cut-off
    session is deleted and the session goes on; anything else stops it)."""
    return {ad.pin(s): ad.key(s) for s in plan if ad.pin(s)}


def run_live(plan, libs, ad, firmware, first_clear=None, connect=None, record=None):
    """The real session. Returns its results (results['one_session'] per step, results['folder']).
    connect(session) -> inner driver; default ct1_stage2_service.connect (finds the camera, switches it to service mode)."""
    R, c = ad.R, ad.c
    if firmware != c.EXPECTED_FIRMWARE:
        raise SystemExit("This is only for firmware %s. Nothing was sent." % c.EXPECTED_FIRMWARE)
    for step in plan:
        ad.prepare(step)
        ad.offline_checks(step, libs[ad.key(step)])
    good, bad = selftest(plan, libs, ad)                 # the flow must pass on the simulated camera on the day, before the real one
    if bad:
        raise SystemExit("The one-session self-test failed (%s). Nothing was sent." % "; ".join(bad))
    import ct1_stage2_service as service
    ad.prepare(plan[0])
    known_before = dict(R.KNOWN_LIBS) if hasattr(R, "KNOWN_LIBS") else None
    if known_before is not None:                         # for this session only: a library of this plan left by a cut-off session
        R.KNOWN_LIBS.update(known_libs(plan, ad))         # is deleted and the session goes on (as fx2_batch.py does)
    try:
        return _live(plan, libs, ad, firmware, first_clear, connect, record, service)
    finally:
        if known_before is not None:
            R.KNOWN_LIBS.clear()
            R.KNOWN_LIBS.update(known_before)


class _SlowReadDriver:
    """Wrap the default USB driver so large CP DMA helpers (e.g. 903-word arri/red, ~6.8s on ZV-E1) do not hit pyusb's 5s timeout."""

    def __init__(self, inner, timeout_ms=25000):
        self._inner = inner
        self._timeout_ms = timeout_ms

    def read(self, length, ep=0, timeout=None):
        return self._inner.read(length, ep, self._timeout_ms if timeout is None else timeout)

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _live(plan, libs, ad, firmware, first_clear, connect, record, service):
    R, c = ad.R, ad.c
    with c.Session(ad.name, test="CT6") as session:
        session.results.update(firmware_shown_on_camera=firmware, plan=[ad.key(s) for s in plan],
                               libraries={ad.key(s): ad.pin(s) for s in plan}, **(record or {}))
        try:
            inner = connect(session) if connect else _SlowReadDriver(service.connect(session), 25000)
        except c.StopTest as exc:
            session.results["one_session_stop"] = "before the first step: %s" % exc
            raise
        try:
            R.service_session(session, inner, lambda cam: body(session, cam, plan, libs, ad, first_clear=first_clear), libs[ad.key(plan[0])])
        except c.StopTest as exc:
            session.results["one_session_stop"] = str(exc)
            raise
        finally:
            time.sleep(3)
            c.print_pnp(session, "after the stop request")
    res = dict(session.results)
    res["folder"] = str(session.dir) if session.dir else None
    return res
