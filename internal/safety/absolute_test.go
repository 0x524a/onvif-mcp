package safety

import (
	"log/slog"
	"strings"
	"testing"
)

const absTool = "ptz.move_absolute"

// A move that only has to be stopped before it is sent (an absolute move) gets a
// lease ptz.stop can mark, without being reported as a running timed motion.
func TestStopWinsBeforeSendMarksTheLeaseWithoutReportingMotion(t *testing.T) {
	p := NewPolicy(PolicyOptions{ControlEnabled: true, Cameras: attestRegistry(), Log: quiet()})
	d := p.Evaluate(opCtx(), "cam-a", absTool, false, StopWinsBeforeSend())
	if d.Blocked != nil {
		t.Fatalf("blocked: %+v", d.Blocked)
	}
	defer d.Lease.Release()
	select {
	case <-d.Lease.Interrupted():
		t.Fatal("interrupted before any stop")
	default:
	}
	if p.InterruptMotion("cam-a") {
		t.Error("an absolute move is not a running timed motion; interrupted_motion must stay false")
	}
	select {
	case <-d.Lease.Interrupted():
	default:
		t.Fatal("ptz.stop must still mark the lease, so the move is not sent after the stop")
	}
}

func TestShortWritesStayUnmarkedByAStop(t *testing.T) {
	ls := NewLeases(nil)
	l, _ := ls.TryAcquire("dev")
	defer l.Release()
	if ls.Interrupt("dev") {
		t.Error("a short write is not motion")
	}
	select {
	case <-l.Interrupted():
		t.Fatal("a lease without StopWinsBeforeSend must not be marked")
	default:
	}
}

func TestMotionAuditRecordsTheSpeedAsATypedNumber(t *testing.T) {
	buf := &syncBuf{}
	p := NewPolicy(PolicyOptions{ControlEnabled: true, Cameras: attestRegistry(), Log: slog.New(slog.NewJSONHandler(buf, nil))})
	pan, speed := 0.5, 0.2
	p.Audit(absTool, "cam-a", false, true, "ok", WithMotion(MotionAudit{Mode: "absolute", Pan: &pan, Speed: &speed}))
	p.Audit(absTool, "cam-a", true, false, "dry_run", WithMotion(MotionAudit{Mode: "absolute", Pan: &pan}))
	recs := buf.records(t)
	if len(recs) != 2 || recs[0]["motion_speed"] != 0.2 || recs[0]["motion_pan"] != 0.5 {
		t.Fatalf("records = %v", recs)
	}
	if _, ok := recs[1]["motion_speed"]; ok {
		t.Errorf("an absent speed must not be logged: %v", recs[1])
	}
}

func TestPolicyResourceNamesBoundedToolsAndTheirFailClosedRule(t *testing.T) {
	p := NewPolicy(PolicyOptions{ControlEnabled: true, Cameras: attestRegistry(), Log: quiet()})
	p.NoteGated(absTool)
	p.NoteBounded(absTool)
	p.NoteBounded(absTool)
	if got := p.BoundedTools(); len(got) != 1 || got[0] != absTool {
		t.Fatalf("bounded = %v", got)
	}
	_, raw := readPolicyWith(t, p, []CameraGrant{{ID: "cam-a", ControlAllowed: true}})
	for _, want := range []string{absTool, "position limits the camera reports", "never clamps", "explicit", "speed"} {
		if !strings.Contains(raw, want) {
			t.Errorf("policy lacks %q:\n%s", want, raw)
		}
	}
	var nilP *Policy
	nilP.NoteBounded(absTool)
	if len(nilP.BoundedTools()) != 0 {
		t.Error("nil policy")
	}
}
