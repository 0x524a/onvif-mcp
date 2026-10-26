package main

import (
	"math"
	"strings"
	"testing"

	"github.com/0x524a/onvif-mcp/internal/testcam"
)

// ptz.move_absolute over the real binary and real stdio: absent with control
// off; with control on a dry run reports the camera's limits and moves nothing,
// dry_run false moves the virtual camera to the target at the default speed,
// and the audit trail records the typed target and speed.
func TestAbsoluteMoveOverStdio(t *testing.T) {
	cam := testcam.Start(t)

	off, _ := startSession(t, controlConfig(t, cam))
	off.initialize()
	if off.toolNamesOver(2)["ptz.move_absolute"] {
		t.Fatal("ptz.move_absolute listed with control off")
	}

	s, se := startSession(t, controlConfig(t, cam), "-enable-control")
	s.initialize()
	if !s.toolNamesOver(2)["ptz.move_absolute"] {
		t.Fatal("ptz.move_absolute missing with -enable-control")
	}
	start := cam.PTZPosition()
	args := map[string]any{"camera": "cam1", "profile": cam.ProfileToken(), "pan": 0.25, "tilt": -0.125}

	dry := s.callOver(3, "ptz.move_absolute", args)
	dd, _ := dry["structuredContent"].(map[string]any)["data"].(map[string]any)
	lim, _ := dd["limits"].(map[string]any)
	if dry["isError"] == true || dd["executed"] != false || dd["dry_run"] != true || lim["pan"] == nil {
		t.Fatalf("dry run = %v", dry)
	}
	if cam.PTZPosition() != start {
		t.Fatal("the dry run moved the camera")
	}

	args["dry_run"] = false
	if moved := s.callOver(4, "ptz.move_absolute", args); moved["isError"] == true {
		t.Fatalf("real move failed: %v", moved)
	}
	if got := cam.PTZPosition(); math.Abs(got.Pan-0.25) > 1e-6 || math.Abs(got.Tilt+0.125) > 1e-6 {
		t.Errorf("testcam at %+v, want pan 0.25 tilt -0.125", got)
	}

	_ = s.stdin.Close()
	if _, ok := s.wait(15e9); !ok {
		t.Fatal("did not exit")
	}
	log := se.String()
	for _, want := range []string{"ptz.move_absolute", "motion_mode=absolute", "motion_pan=0.25", "motion_speed=0.2"} {
		if !strings.Contains(log, want) {
			t.Errorf("audit trail lacks %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, cam.Password()) {
		t.Error("password in the log")
	}
}
