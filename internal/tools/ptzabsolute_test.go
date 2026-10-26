package tools

import (
	"context"
	"encoding/xml"
	"math"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/0x524a/onvif-mcp/internal/config"
	"github.com/0x524a/onvif-mcp/internal/mcperr"
	"github.com/0x524a/onvif-mcp/internal/registry"
	"github.com/0x524a/onvif-mcp/internal/safety"
	"github.com/0x524a/onvif-mcp/internal/testcam"
)

const absTool = "ptz.move_absolute"

const (
	genPTPos   = "http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace"
	genZPos    = "http://www.onvif.org/ver10/tptz/ZoomSpaces/PositionGenericSpace"
	genPTSpeed = "http://www.onvif.org/ver10/tptz/PanTiltSpaces/GenericSpeedSpace"
	genZSpeed  = "http://www.onvif.org/ver10/tptz/ZoomSpaces/ZoomGenericSpeedSpace"
)

func rng(tag, lo, hi string) string {
	return `<tt:` + tag + `><tt:Min>` + lo + `</tt:Min><tt:Max>` + hi + `</tt:Max></tt:` + tag + `>`
}

// space renders one space description of kind; ranges are pre-rendered rng()s.
func space(kind, uri string, ranges ...string) string {
	return `<tt:` + kind + `><tt:URI>` + uri + `</tt:URI>` + strings.Join(ranges, "") + `</tt:` + kind + `>`
}

func ptPos(x, y string) string {
	return space("AbsolutePanTiltPositionSpace", genPTPos, x, y)
}

func zPos(x string) string { return space("AbsoluteZoomPositionSpace", genZPos, x) }

var (
	full        = rng("XRange", "-1", "1")
	fullY       = rng("YRange", "-1", "1")
	unit        = rng("XRange", "0", "1")
	speedSpaces = space("PanTiltSpeedSpace", genPTSpeed, unit) + space("ZoomSpeedSpace", genZSpeed, unit)
	// genericAbsoluteSpaces is what the fixture reports by default: the generic
	// position spaces over -1..1 (zoom 0..1) and the generic speed spaces 0..1.
	genericAbsoluteSpaces = ptPos(full, fullY) + zPos(unit) + speedSpaces
)

func (r *motionRig) abs(t *testing.T, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	m := map[string]any{"camera": "fx", "profile": "prof"}
	for k, v := range args {
		m[k] = v
	}
	return call(t, r.cs, absTool, m)
}

// refused asserts res is a refusal with code that sent no AbsoluteMove.
func refused(t *testing.T, fx *ptzFx, res *mcp.CallToolResult, code string, want ...string) {
	t.Helper()
	got, hint := errCode(t, res)
	if !res.IsError || got != code || hint == "" {
		t.Fatalf("code=%q (want %q) hint=%q: %s", got, code, hint, wire(t, res))
	}
	all := wire(t, res)
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("refusal lacks %q: %s", w, all)
		}
	}
	if n := fx.count("AbsoluteMove"); n != 0 {
		t.Fatalf("%d AbsoluteMove requests for a refused call", n)
	}
}

func TestMoveAbsoluteIsAbsentWithControlOffButNamedByThePolicy(t *testing.T) {
	r := newMotionRig(t, newPtzFx(t), false, true, 5)
	if toolNames(t, r.cs)[absTool] {
		t.Fatal("must not be listed while control is off")
	}
	gated := strings.Join(r.policy.GatedTools(), ",")
	bounded := strings.Join(r.policy.BoundedTools(), ",")
	if !strings.Contains(gated, absTool) || bounded != absTool {
		t.Errorf("gated = %s, bounded = %s", gated, bounded)
	}
}

func TestMoveAbsoluteDryRunIsTheDefaultReadsTheLimitsAndSendsNothing(t *testing.T) {
	fx := newPtzFx(t)
	r := newMotionRig(t, fx, true, true, 5)
	d := dataMap(t, r.abs(t, map[string]any{"pan": 0.5, "tilt": -0.25, "zoom": 0.75})) // dry_run omitted
	if d["executed"] != false || d["dry_run"] != true || d["mode"] != "absolute" || d["profile"] != "prof" {
		t.Errorf("data = %v", d)
	}
	req, _ := d["requested"].(map[string]any)
	if req["pan"] != 0.5 || req["tilt"] != -0.25 || req["zoom"] != 0.75 {
		t.Errorf("requested = %v", req)
	}
	if d["speed"] != defaultAbsoluteSpeed {
		t.Errorf("speed = %v, want the conservative default %v", d["speed"], defaultAbsoluteSpeed)
	}
	if s, _ := d["space_sent"].(string); !strings.Contains(s, genPTPos) || !strings.Contains(s, genZPos) ||
		!strings.Contains(s, genPTSpeed) || !strings.Contains(s, genZSpeed) {
		t.Errorf("space_sent = %q", s)
	}
	lim, _ := d["limits"].(map[string]any)
	pan, _ := lim["pan"].(map[string]any)
	if pan["min"] != -1.0 || pan["max"] != 1.0 || !strings.Contains(pan["source"].(string), "camera") {
		t.Errorf("limits = %v", lim)
	}
	if sp, _ := lim["speed"].(map[string]any); sp["max"] != maxAbsoluteSpeed {
		t.Errorf("speed limit = %v, want max %v (server cap under the camera's 1)", sp, maxAbsoluteSpeed)
	}
	if fx.count("AbsoluteMove") != 0 {
		t.Fatal("a dry run sent AbsoluteMove")
	}
	for _, op := range []string{"GetProfiles", "GetConfigurationOptions", "GetConfiguration"} {
		if fx.count(op) != 1 {
			t.Errorf("a dry run must read %s once: %d", op, fx.count(op))
		}
	}
	if fx.count("GetStatus") != 0 {
		t.Error("no position is read before a move")
	}
	a := r.audit.records(t)
	last := a[len(a)-1]
	if last["dry_run"] != true || last["executed"] != false || last["motion_mode"] != "absolute" ||
		last["motion_pan"] != 0.5 || last["motion_tilt"] != -0.25 || last["motion_zoom"] != 0.75 ||
		last["motion_speed"] != defaultAbsoluteSpeed {
		t.Errorf("audit = %v", last)
	}
}

// absoluteWire decodes an AbsoluteMove body namespace-aware, as a strict camera
// does, and returns each vector element as "Parent/Child" -> attributes.
func absoluteWire(t *testing.T, body string) map[string]map[string]string {
	t.Helper()
	i := strings.Index(body, "<tptz:AbsoluteMove")
	j := strings.Index(body, "</tptz:AbsoluteMove>")
	if i < 0 || j < 0 {
		t.Fatalf("no AbsoluteMove in %s", body)
	}
	dec := xml.NewDecoder(strings.NewReader(body[i : j+len("</tptz:AbsoluteMove>")]))
	out := map[string]map[string]string{}
	var stack []string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch e := tok.(type) {
		case xml.StartElement:
			want := "http://www.onvif.org/ver20/ptz/wsdl"
			if e.Name.Local == "PanTilt" || e.Name.Local == "Zoom" {
				want = "http://www.onvif.org/ver10/schema"
			}
			if e.Name.Space != want {
				t.Errorf("<%s> is in %q, want %q", e.Name.Local, e.Name.Space, want)
			}
			if len(stack) > 0 && (e.Name.Local == "PanTilt" || e.Name.Local == "Zoom") {
				attrs := map[string]string{}
				for _, a := range e.Attr {
					attrs[a.Name.Local] = a.Value
				}
				out[stack[len(stack)-1]+"/"+e.Name.Local] = attrs
			}
			stack = append(stack, e.Name.Local)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		}
	}
	return out
}

func TestMoveAbsoluteRealCallSendsOnePositionWithExplicitSpacesAndSpeed(t *testing.T) {
	fx := newPtzFx(t)
	r := newMotionRig(t, fx, true, true, 5)
	d := dataMap(t, r.abs(t, map[string]any{"pan": 0.5, "tilt": -0.25, "zoom": 0.75, "dry_run": false}))
	if d["executed"] != true || d["dry_run"] != false {
		t.Errorf("data = %v", d)
	}
	ops := fx.named("AbsoluteMove")
	if len(ops) != 1 {
		t.Fatalf("AbsoluteMove requests = %d", len(ops))
	}
	if !strings.Contains(ops[0].body, `<tptz:ProfileToken>prof</tptz:ProfileToken>`) {
		t.Errorf("profile:\n%s", ops[0].body)
	}
	w := absoluteWire(t, ops[0].body)
	want := map[string]map[string]string{
		"Position/PanTilt": {"x": "0.5", "y": "-0.25", "space": genPTPos},
		"Position/Zoom":    {"x": "0.75", "space": genZPos},
		"Speed/PanTilt":    {"x": "0.2", "y": "0.2", "space": genPTSpeed},
		"Speed/Zoom":       {"x": "0.2", "space": genZSpeed},
	}
	for k, attrs := range want {
		for a, v := range attrs {
			if w[k][a] != v {
				t.Errorf("%s %s = %q, want %q (wire %v)", k, a, w[k][a], v, w)
			}
		}
	}
	if note, _ := d["note"].(string); !strings.Contains(note, "ptz.status") || len(note) > 256 {
		t.Errorf("note = %q", note)
	}
	a := r.audit.records(t)
	if last := a[len(a)-1]; last["executed"] != true || last["outcome"] != "ok" || last["motion_speed"] != 0.2 {
		t.Errorf("audit = %v", last)
	}
}

func TestMoveAbsoluteSendsSpeedOnlyForTheMovingPart(t *testing.T) {
	fx := newPtzFx(t)
	r := newMotionRig(t, fx, true, true, 5)
	dataMap(t, r.abs(t, map[string]any{"zoom": 0.3, "speed": 0.5, "dry_run": false}))
	w := absoluteWire(t, fx.named("AbsoluteMove")[0].body)
	if _, ok := w["Position/PanTilt"]; ok {
		t.Errorf("a zoom-only move sent a pan/tilt position: %v", w)
	}
	if _, ok := w["Speed/PanTilt"]; ok {
		t.Errorf("a zoom-only move sent a pan/tilt speed: %v", w)
	}
	if w["Speed/Zoom"]["x"] != "0.5" || w["Position/Zoom"]["x"] != "0.3" {
		t.Errorf("wire = %v", w)
	}
}

// ---- input refusals, before any camera traffic -------------------------------

func TestMoveAbsoluteInputRefusalsNeedNoCameraAndRefundTheToken(t *testing.T) {
	fx := newPtzFx(t)
	r := newMotionRig(t, fx, true, true, 5)
	cases := map[string]struct {
		args map[string]any
		want []string
	}{
		"no axes":          {map[string]any{}, []string{"at least one"}},
		"pan without tilt": {map[string]any{"pan": 0.1}, []string{"pan and tilt", "ptz.status"}},
		"tilt without pan": {map[string]any{"tilt": 0.1}, []string{"pan and tilt", "ptz.status"}},
		"pan over cap":     {map[string]any{"pan": math.Nextafter(1, 2), "tilt": 0}, []string{"pan", "server cap", "-1", "refused, not clamped"}},
		"tilt over cap":    {map[string]any{"pan": 0, "tilt": -1.5}, []string{"tilt", "server cap"}},
		"zoom over cap":    {map[string]any{"zoom": 1e308}, []string{"zoom", "server cap"}},
		"speed zero":       {map[string]any{"zoom": 0.5, "speed": 0}, []string{"speed", "0.5"}},
		"speed negative":   {map[string]any{"zoom": 0.5, "speed": -0.1}, []string{"speed"}},
		"speed underflows": {map[string]any{"zoom": 0.5, "speed": 5e-324}, []string{"speed", "0.01"}},
		"speed below min":  {map[string]any{"zoom": 0.5, "speed": math.Nextafter(minAbsoluteSpeed, 0)}, []string{"speed", "server cap"}},
		"speed over cap":   {map[string]any{"zoom": 0.5, "speed": math.Nextafter(maxAbsoluteSpeed, 1)}, []string{"speed", "server cap"}},
		"profile too big":  {map[string]any{"zoom": 0.5, "profile": strings.Repeat("A", 129)}, []string{"profile"}},
	}
	for name, c := range cases {
		for _, dry := range []bool{true, false} {
			a := map[string]any{"dry_run": dry}
			for k, v := range c.args {
				a[k] = v
			}
			t.Run(name, func(t *testing.T) {
				res := r.abs(t, a)
				refused(t, fx, res, "invalid_argument", c.want...)
				if _, hint := errCode(t, res); !strings.Contains(hint, absTool) && !strings.Contains(hint, "media.profiles") {
					t.Errorf("hint must give a corrected call: %q", hint)
				}
			})
		}
	}
	if n := fx.count("GetProfiles") + fx.count("GetConfigurationOptions"); n != 0 {
		t.Errorf("input refusals reached the camera: %d reads", n)
	}
	if res := r.abs(t, map[string]any{"zoom": 0.5, "dry_run": false}); res.IsError {
		t.Fatalf("the rate token was not refunded: %s", wire(t, res))
	}
}

func TestMoveAbsoluteBoundariesAreInclusive(t *testing.T) {
	fx := newPtzFx(t)
	r := newMotionRig(t, fx, true, true, 5)
	for _, a := range []map[string]any{
		{"pan": 1, "tilt": -1, "zoom": 1, "speed": maxAbsoluteSpeed},
		{"pan": -1, "tilt": 1, "zoom": 0, "speed": minAbsoluteSpeed},
	} {
		if res := r.abs(t, a); res.IsError {
			t.Errorf("%v must be accepted: %s", a, wire(t, res))
		}
	}
}

func TestValidateAbsoluteRefusesNonFiniteAndNormalisesNegativeZero(t *testing.T) {
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		zero := 0.0
		for _, in := range []MoveAbsoluteIn{
			{Profile: "p", Pan: &v, Tilt: &zero},
			{Profile: "p", Pan: &zero, Tilt: &v},
			{Profile: "p", Zoom: &v},
			{Profile: "p", Zoom: &zero, Speed: &v},
		} {
			if _, te := validateAbsolute(in); te == nil || te.Code != mcperr.CodeInvalidArgument || !te.NotSent ||
				!strings.Contains(te.Message, "finite") {
				t.Errorf("%v in %+v: %+v", v, in, te)
			}
		}
	}
	nz := math.Copysign(0, -1)
	tgt, te := validateAbsolute(MoveAbsoluteIn{Profile: "p", Pan: &nz, Tilt: &nz, Zoom: &nz})
	if te != nil || math.Signbit(tgt.panTilt[0]) || math.Signbit(tgt.panTilt[1]) || math.Signbit(*tgt.zoom) {
		t.Errorf("-0 must be normalised to 0: %+v %+v", tgt, te)
	}
	if tgt.speed != defaultAbsoluteSpeed {
		t.Errorf("omitted speed = %v, want %v", tgt.speed, defaultAbsoluteSpeed)
	}
}

// ---- camera-reported limits ---------------------------------------------------

func TestMoveAbsoluteRefusesATargetOutsideTheCameraReportedRange(t *testing.T) {
	fx := newPtzFx(t)
	fx.spaces = ptPos(rng("XRange", "-0.5", "0.5"), rng("YRange", "-0.2", "0.9")) + zPos(rng("XRange", "0.1", "0.9")) + speedSpaces
	r := newMotionRig(t, fx, true, true, 5)
	if res := r.abs(t, map[string]any{"pan": 0.5, "tilt": -0.2, "zoom": 0.9}); res.IsError {
		t.Fatalf("the camera's own bounds must be accepted: %s", wire(t, res))
	}
	cases := []struct {
		args map[string]any
		want []string
	}{
		{map[string]any{"pan": math.Nextafter(0.5, 1), "tilt": 0}, []string{"pan", "-0.5", "0.5", "camera", "refused, not clamped"}},
		{map[string]any{"pan": -0.6, "tilt": 0}, []string{"pan", "-0.5"}},
		{map[string]any{"pan": 0, "tilt": -0.3}, []string{"tilt", "-0.2", "0.9"}},
		{map[string]any{"zoom": 0}, []string{"zoom", "0.1", "0.9"}},
	}
	for _, c := range cases {
		for _, dry := range []bool{true, false} {
			c.args["dry_run"] = dry
			res := r.abs(t, c.args)
			refused(t, fx, res, "invalid_argument", c.want...)
			if _, hint := errCode(t, res); !strings.Contains(hint, absTool) {
				t.Errorf("hint must give a corrected call: %q", hint)
			}
		}
	}
	// Every refusal was NotSent: the single token is still there.
	if res := r.abs(t, map[string]any{"zoom": 0.5, "dry_run": false}); res.IsError {
		t.Fatalf("the rate token was not refunded: %s", wire(t, res))
	}
}

func TestMoveAbsoluteIntersectsDuplicateSpacesAndConfigurationLimits(t *testing.T) {
	fx := newPtzFx(t)
	fx.spaces = ptPos(full, fullY) + ptPos(rng("XRange", "-0.8", "0.6"), fullY) + zPos(unit) + speedSpaces
	fx.cfgLimits = `<tt:PanTiltLimits><tt:Range><tt:URI>` + genPTPos + `</tt:URI>` +
		rng("XRange", "-0.7", "0.9") + rng("YRange", "-0.4", "0.4") + `</tt:Range></tt:PanTiltLimits>` +
		`<tt:ZoomLimits><tt:Range><tt:URI>` + genZPos + `</tt:URI>` + rng("XRange", "0", "0.5") + `</tt:Range></tt:ZoomLimits>`
	r := newMotionRig(t, fx, true, true, 5)
	d := dataMap(t, r.abs(t, map[string]any{"pan": 0.6, "tilt": 0.4, "zoom": 0.5}))
	lim, _ := d["limits"].(map[string]any)
	pan, _ := lim["pan"].(map[string]any)
	tilt, _ := lim["tilt"].(map[string]any)
	zoom, _ := lim["zoom"].(map[string]any)
	if pan["min"] != -0.7 || pan["max"] != 0.6 || tilt["min"] != -0.4 || tilt["max"] != 0.4 || zoom["max"] != 0.5 {
		t.Errorf("limits = %v", lim)
	}
	if s, _ := pan["source"].(string); !strings.Contains(s, "configuration limits") {
		t.Errorf("pan source = %q", s)
	}
	refused(t, fx, r.abs(t, map[string]any{"pan": 0.61, "tilt": 0}), "invalid_argument", "pan", "0.6")
	refused(t, fx, r.abs(t, map[string]any{"pan": -0.75, "tilt": 0}), "invalid_argument", "pan", "-0.7", "configuration limits")
	refused(t, fx, r.abs(t, map[string]any{"zoom": 0.51}), "invalid_argument", "zoom", "0.5")
}

func TestMoveAbsoluteFailsClosedWhenLimitsAreAbsentOrUnusable(t *testing.T) {
	both := map[string]any{"pan": 0.1, "tilt": 0.1}
	zoomOnly := map[string]any{"zoom": 0.1}
	cases := []struct {
		name, spaces, cfg string
		args              map[string]any
		code              string
		want              []string
	}{
		{"no spaces at all", "", "", both, "not_supported", []string{"limits"}},
		{"no generic pan/tilt space", space("AbsolutePanTiltPositionSpace", "urn:degrees", rng("XRange", "-180", "180"),
			rng("YRange", "-90", "90")) + zPos(unit) + speedSpaces, "", both, "not_supported", []string{"generic", "pan"}},
		{"no generic zoom space", ptPos(full, fullY) + speedSpaces, "", zoomOnly, "not_supported", []string{"zoom"}},
		{"no x range", ptPos("", fullY) + speedSpaces, "", both, "not_supported", []string{"pan"}},
		{"a range missing its min", ptPos(`<tt:XRange><tt:Max>1</tt:Max></tt:XRange>`, fullY) + speedSpaces, "", both,
			"not_supported", []string{"pan"}},
		{"a duplicate without a range", ptPos(full, fullY) + ptPos("", fullY) + speedSpaces, "", both, "not_supported",
			[]string{"pan"}},
		{"no y range", ptPos(full, "") + speedSpaces, "", both, "not_supported", []string{"tilt"}},
		{"inverted range", ptPos(rng("XRange", "1", "-1"), fullY) + speedSpaces, "", both, "device_fault", []string{"pan", "unusable"}},
		{"zero-width range", ptPos(full, rng("YRange", "0.1", "0.1")) + speedSpaces, "", both, "device_fault", []string{"tilt", "unusable"}},
		{"non-finite range", ptPos(rng("XRange", "-INF", "INF"), fullY) + speedSpaces, "", both, "device_fault", []string{"pan", "unusable"}},
		{"NaN range", zPos(rng("XRange", "NaN", "1")) + speedSpaces, "", zoomOnly, "device_fault", []string{"zoom", "unusable"}},
		{"duplicates do not overlap", ptPos(rng("XRange", "-1", "-0.5"), fullY) + ptPos(rng("XRange", "0.5", "1"), fullY) +
			speedSpaces, "", both, "device_fault", []string{"pan", "unusable"}},
		{"no pan/tilt speed space", ptPos(full, fullY) + space("ZoomSpeedSpace", genZSpeed, unit), "", both, "not_supported",
			[]string{"speed", "default speed"}},
		{"no zoom speed space", zPos(unit) + space("PanTiltSpeedSpace", genPTSpeed, unit), "", zoomOnly, "not_supported",
			[]string{"speed"}},
		{"speed space only above the cap", zPos(unit) + space("ZoomSpeedSpace", genZSpeed, rng("XRange", "0.6", "1")), "", zoomOnly,
			"not_supported", []string{"speed", "0.6"}},
		{"configuration limits in another space", genericAbsoluteSpaces,
			`<tt:PanTiltLimits><tt:Range><tt:URI>urn:degrees</tt:URI>` + rng("XRange", "-170", "170") + rng("YRange", "-90", "0") +
				`</tt:Range></tt:PanTiltLimits>`, both, "not_supported", []string{"configuration limits", "space"}},
		{"configuration limits with an empty space", genericAbsoluteSpaces,
			`<tt:PanTiltLimits><tt:Range><tt:URI></tt:URI>` + full + fullY + `</tt:Range></tt:PanTiltLimits>`, both,
			"not_supported", []string{"configuration limits"}},
		{"configuration limits without a range", genericAbsoluteSpaces,
			`<tt:ZoomLimits></tt:ZoomLimits>`, zoomOnly, "not_supported", []string{"configuration limits", "zoom"}},
		{"configuration limits without a tilt range", genericAbsoluteSpaces,
			`<tt:PanTiltLimits><tt:Range><tt:URI>` + genPTPos + `</tt:URI>` + full + `</tt:Range></tt:PanTiltLimits>`, both,
			"not_supported", []string{"configuration limits", "tilt"}},
		{"configuration limits inverted", genericAbsoluteSpaces,
			`<tt:ZoomLimits><tt:Range><tt:URI>` + genZPos + `</tt:URI>` + rng("XRange", "0.9", "0.1") + `</tt:Range></tt:ZoomLimits>`,
			zoomOnly, "device_fault", []string{"zoom", "unusable"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := newPtzFx(t)
			fx.spaces, fx.cfgLimits = c.spaces, c.cfg
			r := newMotionRig(t, fx, true, true, 5)
			for _, dry := range []bool{true, false} {
				a := map[string]any{"dry_run": dry}
				for k, v := range c.args {
					a[k] = v
				}
				res := r.abs(t, a)
				refused(t, fx, res, c.code, c.want...)
				if errField(res, "retryable") != false {
					t.Errorf("a camera's report will not change by retrying: %s", wire(t, res))
				}
			}
			if res := r.abs(t, map[string]any{"pan": 0.1, "tilt": 0.1, "zoom": 0.1, "dry_run": false}); !res.IsError {
				t.Fatalf("the camera's limits did not change: %s", wire(t, res))
			}
		})
	}
}

// The axis that has limits still moves when another axis has none, as long as
// the call does not ask for the unbounded one.
func TestMoveAbsoluteChecksOnlyTheRequestedAxes(t *testing.T) {
	fx := newPtzFx(t)
	fx.spaces = zPos(unit) + space("ZoomSpeedSpace", genZSpeed, unit) // no pan/tilt at all
	r := newMotionRig(t, fx, true, true, 5)
	if res := r.abs(t, map[string]any{"zoom": 0.4, "dry_run": false}); res.IsError {
		t.Fatalf("%s", wire(t, res))
	}
}

func TestMoveAbsoluteSpeedMustLieInTheCameraSpeedRange(t *testing.T) {
	fx := newPtzFx(t)
	fx.spaces = zPos(unit) + space("ZoomSpeedSpace", genZSpeed, rng("XRange", "0.3", "1"))
	r := newMotionRig(t, fx, true, true, 5)
	// The default 0.2 is below this camera's minimum: refused, with the range.
	refused(t, fx, r.abs(t, map[string]any{"zoom": 0.4}), "invalid_argument", "speed", "0.3", "0.5")
	d := dataMap(t, r.abs(t, map[string]any{"zoom": 0.4, "speed": 0.3}))
	if sp, _ := d["limits"].(map[string]any)["speed"].(map[string]any); sp["min"] != 0.3 || sp["max"] != 0.5 {
		t.Errorf("speed limit = %v", sp)
	}
}

func TestMoveAbsoluteRefusesWhenTheLimitReadsFail(t *testing.T) {
	for _, op := range []string{"GetConfigurationOptions", "GetConfiguration"} {
		t.Run(op, func(t *testing.T) {
			fx := newPtzFx(t)
			fx.on(op, func(_ int, w http.ResponseWriter, _ *http.Request, _ string) bool {
				faultReply(w, "not implemented")
				return true
			})
			r := newMotionRig(t, fx, true, true, 5)
			for _, dry := range []bool{true, false} {
				res := r.abs(t, map[string]any{"zoom": 0.4, "dry_run": dry})
				code, hint := errCode(t, res)
				if !res.IsError || code == "" || !strings.Contains(hint, "refused") || !strings.Contains(hint, "limits") {
					t.Fatalf("code=%q hint=%q: %s", code, hint, wire(t, res))
				}
				if strings.Contains(hint, "may or may not have been executed") {
					t.Errorf("nothing was sent, so the outcome is not unknown: %q", hint)
				}
				if code != "device_fault" || errField(res, "operation") != op {
					t.Errorf("code=%q operation=%v, want the camera's fault on %s", code, errField(res, "operation"), op)
				}
			}
			if fx.count("AbsoluteMove") != 0 {
				t.Fatal("moved without its limits")
			}
			// NotSent: the refused real call gave its rate token back.
			fx.on(op, nil)
			if res := r.abs(t, map[string]any{"zoom": 0.4, "dry_run": false}); res.IsError {
				t.Fatalf("the rate token was not refunded: %s", wire(t, res))
			}
		})
	}
}

func TestMoveAbsoluteProfileRefusals(t *testing.T) {
	fx := newPtzFx(t, "main", "sub", "noptz")
	fx.noPTZ["noptz"] = true
	r := newMotionRig(t, fx, true, true, 5)
	res := r.abs(t, map[string]any{"zoom": 0.1, "profile": "typo"})
	refused(t, fx, res, "invalid_argument", "main", "sub")
	refused(t, fx, r.abs(t, map[string]any{"zoom": 0.1, "profile": "noptz"}), "not_supported")
	if fx.count("GetConfigurationOptions") != 0 {
		t.Error("limits were read for a profile that cannot move")
	}
}

// ---- after the send -----------------------------------------------------------

func TestMoveAbsoluteFaultAfterSendCarriesTheUnknownStateHintAndIsNotRetried(t *testing.T) {
	fx := newPtzFx(t)
	fx.on("AbsoluteMove", func(_ int, w http.ResponseWriter, _ *http.Request, _ string) bool {
		faultReply(w, "position out of range")
		return true
	})
	r := newMotionRig(t, fx, true, true, 5)
	res := r.abs(t, map[string]any{"pan": 0.1, "tilt": 0.1, "dry_run": false})
	_, hint := errCode(t, res)
	if !res.IsError || !strings.Contains(hint, "may or may not have been executed") || errField(res, "retryable") != false ||
		!strings.Contains(hint, "never resends") {
		t.Fatalf("hint=%q: %s", hint, wire(t, res))
	}
	if fx.count("AbsoluteMove") != 1 {
		t.Errorf("a failed move must never be retried: %d requests", fx.count("AbsoluteMove"))
	}
	a := r.audit.records(t)
	if last := a[len(a)-1]; last["executed"] != true || last["outcome"] != "device_fault" {
		t.Errorf("audit = %v", last)
	}
}

// The rate limit is per device and shared with the other moves.
func TestMoveAbsoluteSharesTheRateLimitWithRelativeMoves(t *testing.T) {
	fx := newPtzFx(t)
	r := newMotionRig(t, fx, true, true, 5)
	dataMap(t, r.move(t, map[string]any{"pan": 0.1, "dry_run": false}))
	res := r.abs(t, map[string]any{"zoom": 0.1, "dry_run": false})
	if code, _ := errCode(t, res); code != "blocked_by_policy" || !strings.Contains(wire(t, res), "retry_after_seconds") {
		t.Fatalf("%s", wire(t, res))
	}
	if fx.count("AbsoluteMove") != 0 {
		t.Error("sent inside the interval")
	}
}

func TestMoveAbsoluteRefusesAnUngrantedCamera(t *testing.T) {
	fx := newPtzFx(t)
	r := newMotionRig(t, fx, true, true, 5)
	res := call(t, r.cs, absTool, map[string]any{"camera": "fx-fixed", "profile": "prof", "zoom": 0.1, "dry_run": false})
	if code, _ := errCode(t, res); code != "blocked_by_policy" {
		t.Fatalf("%s", wire(t, res))
	}
	if fx.count("AbsoluteMove")+fx.count("GetProfiles") != 0 {
		t.Error("an ungranted camera was contacted")
	}
}

// A ptz.stop that arrives while the move is still being validated wins: the
// move is not sent at all.
func TestPTZStopDuringAbsoluteValidationCancelsTheMove(t *testing.T) {
	fx := newPtzFx(t)
	hold := make(chan struct{})
	fx.on("GetConfiguration", func(_ int, _ http.ResponseWriter, r *http.Request, _ string) bool {
		select {
		case <-hold:
		case <-r.Context().Done():
		}
		return false
	})
	r := newMotionRig(t, fx, true, true, 5)
	var res *mcp.CallToolResult
	done := make(chan struct{})
	fx.bg(t, func() { defer close(done); res = r.abs(t, map[string]any{"zoom": 0.5, "dry_run": false}) })
	fx.waitCount(t, "GetConfiguration", 1, 5*time.Second)
	sd := dataMap(t, r.stop(t, nil))
	if sd["executed"] != true {
		t.Errorf("ptz.stop = %v", sd)
	}
	close(hold)
	<-done
	if code, _ := errCode(t, res); code != "blocked_by_policy" || !strings.Contains(wire(t, res), "nothing was sent") {
		t.Fatalf("the move must give way to the stop: %s", wire(t, res))
	}
	if fx.count("AbsoluteMove") != 0 {
		t.Fatal("the move was sent after the stop")
	}
	// The refusal was NotSent, so it cost no rate token.
	if res := r.abs(t, map[string]any{"zoom": 0.5, "dry_run": false}); res.IsError {
		t.Fatalf("%s", wire(t, res))
	}
}

// A ptz.stop that lands while the move is on the wire may reach the camera
// before the move does. The move then sends its own stop after its send, so the
// stop is never overtaken, and says so.
func TestPTZStopDuringTheAbsoluteSendIsFollowedByTheMovesOwnStop(t *testing.T) {
	fx := newPtzFx(t)
	fx.on("AbsoluteMove", func(_ int, _ http.ResponseWriter, r *http.Request, _ string) bool {
		deadline := time.Now().Add(5 * time.Second)
		for fx.count("Stop") == 0 && time.Now().Before(deadline) && r.Context().Err() == nil {
			time.Sleep(5 * time.Millisecond)
		}
		return false
	})
	r := newMotionRig(t, fx, true, true, 5)
	var res *mcp.CallToolResult
	done := make(chan struct{})
	fx.bg(t, func() { defer close(done); res = r.abs(t, map[string]any{"zoom": 0.5, "dry_run": false}) })
	fx.waitCount(t, "AbsoluteMove", 1, 5*time.Second)
	dataMap(t, r.stop(t, nil))
	<-done
	d := dataMap(t, res)
	if d["executed"] != true || d["stop_status"] == nil {
		t.Fatalf("data = %v", d)
	}
	if note, _ := d["note"].(string); !strings.Contains(note, "ptz.stop") || !strings.Contains(note, "ptz.status") {
		t.Errorf("note = %q", note)
	}
	stops, move := fx.named("Stop"), fx.named("AbsoluteMove")
	if len(stops) < 2 || !stops[len(stops)-1].at.After(move[0].at) {
		t.Fatalf("the move's own stop must follow its send: %d stops", len(stops))
	}
}

// Without a stop, a real move sends no Stop of its own.
func TestMoveAbsoluteSendsNoStopOfItsOwnWhenNobodyAskedForOne(t *testing.T) {
	fx := newPtzFx(t)
	r := newMotionRig(t, fx, true, true, 5)
	d := dataMap(t, r.abs(t, map[string]any{"zoom": 0.5, "dry_run": false}))
	if fx.count("Stop") != 0 || d["stop_status"] != nil {
		t.Errorf("Stop requests = %d, data = %v", fx.count("Stop"), d)
	}
}

func TestOutsideIsSafeWithoutARange(t *testing.T) {
	if te := outside("cam", "pan", 0.5, nil); te == nil || !te.NotSent || te.Code != mcperr.CodeNotSupported {
		t.Errorf("%+v", te)
	}
}

func TestMoveAbsoluteIsDestructiveAndIdempotent(t *testing.T) {
	r := newMotionRig(t, newPtzFx(t), true, true, 5)
	res, err := r.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range res.Tools {
		if x.Name != absTool {
			continue
		}
		a := x.Annotations
		if a == nil || !a.IdempotentHint || a.ReadOnlyHint || a.DestructiveHint == nil || !*a.DestructiveHint ||
			a.OpenWorldHint == nil || *a.OpenWorldHint {
			t.Errorf("annotations = %+v", a)
		}
		return
	}
	t.Fatal("not listed")
}

func TestMoveAbsoluteSchemaAndDescriptionsMakeNoUnverifiedClaims(t *testing.T) {
	r := newMotionRig(t, newPtzFx(t), true, true, 5)
	res, err := r.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	banned := regexp.MustCompile(`(?i)\b(left|right|up|down|degrees?|radians?|clockwise|counter-?clockwise|fraction|percent|zoom in|zoom out|towards?)\b`)
	for _, x := range res.Tools {
		if x.Name != absTool {
			continue
		}
		schema := wireOf(t, x.InputSchema)
		if m := banned.FindString(x.Description + schema); m != "" {
			t.Errorf("unverified claim %q in the tool text/schema", m)
		}
		if strings.Contains(schema, `"minimum"`) || strings.Contains(schema, `"maximum"`) || strings.Contains(schema, "exclusiveM") {
			t.Errorf("the range refusal must belong to the handler, not the SDK schema: %s", schema)
		}
		if !strings.Contains(schema, `"minLength":1`) || !strings.Contains(schema, `"required":["camera","profile"]`) {
			t.Errorf("schema: %s", schema)
		}
		for _, want := range []string{"dry_run", "ptz.stop", "ptz.status", "media.profiles", "refused, not clamped",
			"speed", "0.5", "0.2", "defined by the camera", "limits"} {
			if !strings.Contains(x.Description+schema, want) {
				t.Errorf("text lacks %q", want)
			}
		}
		return
	}
	t.Fatal("not listed")
}

// ---- against the onvif-go virtual camera ----------------------------------

func TestMoveAbsoluteEndToEndMovesTheTestcamToTheTarget(t *testing.T) {
	cam := testcam.Start(t)
	reg := registry.New(&config.Config{Cameras: map[string]*config.Camera{
		"cam-a": {ID: "cam-a", Endpoint: cam.Endpoint(), Username: cam.Username(), Password: cam.Password(), Control: true},
	}})
	policy := safety.NewPolicy(safety.PolicyOptions{ControlEnabled: true, Cameras: reg, Interval: time.Hour, Burst: 1, Log: quietLog()})
	srv := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPTZMotion(srv, Deps{Reg: reg, Log: quietLog(), Policy: policy})
	cs := connectTo(t, srv)

	args := map[string]any{"camera": "cam-a", "profile": cam.ProfileToken(), "pan": 0.3, "tilt": -0.2, "zoom": 0.4}
	dry := dataMap(t, call(t, cs, absTool, args))
	if dry["executed"] != false {
		t.Fatalf("dry = %v", dry)
	}
	args["dry_run"] = false
	if d := dataMap(t, call(t, cs, absTool, args)); d["executed"] != true {
		t.Fatalf("data = %v", d)
	}
	got := cam.PTZPosition()
	near := func(a, b float64) bool { return math.Abs(a-b) < 1e-6 }
	if !near(got.Pan, 0.3) || !near(got.Tilt, -0.2) || !near(got.Zoom, 0.4) {
		t.Errorf("testcam at %+v, want (0.3, -0.2, 0.4)", got)
	}
}

func TestStopWinsBeforeSendIsRefusedOutsideRiskWrite(t *testing.T) {
	for _, risk := range []safety.RiskClass{safety.RiskRead, safety.RiskHalt} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("StopWinsBeforeSend on risk %s must panic", risk)
				}
			}()
			srv := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
			h := func(context.Context, *mcp.CallToolRequest, haltIn) (*mcp.CallToolResult, mcperr.Out[haltOut], error) {
				return nil, mcperr.OK(haltOut{}), nil
			}
			GuardedTool(srv, Deps{Policy: &safety.Policy{}}, risk, &mcp.Tool{Name: "x", Description: "x"}, h, nil, StopWinsBeforeSend())
		}()
	}
}
