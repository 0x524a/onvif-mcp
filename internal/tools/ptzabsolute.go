package tools

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	onvif "github.com/0x524a/onvif-go"
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/0x524a/onvif-mcp/internal/mcperr"
	"github.com/0x524a/onvif-mcp/internal/redact"
	"github.com/0x524a/onvif-mcp/internal/safety"
)

// ptz.move_absolute moves to a target position, the command whose reach is the
// camera's whole range. What bounds it, in the order the call checks:
//
//  1. Server caps on the input, before any camera traffic: positions within
//     -1..1 (the generic position spaces are normalised, so nothing outside is a
//     generic-space value whatever a camera reports), speed from
//     minAbsoluteSpeed (so no speed underflows to 0 on a camera that parses it
//     as a 32-bit float) to maxAbsoluteSpeed, pan and tilt passed together.
//  2. The camera's own limits, read on every call (GetConfigurationOptions for
//     the generic space ranges, GetConfiguration for configured limits) and
//     intersected. A requested axis whose limits are absent, unreadable,
//     non-finite, inverted, zero-width or in a space this server cannot compare
//     refuses the whole move. Nothing is ever clamped into range.
//  3. An explicit speed in the generic speed space on every moving part, within
//     the camera's reported speed range, so the camera's default speed (often
//     its maximum) never applies.
//  4. The write gates every move has (dry run by default, per-camera grant, the
//     per-device rate limit and lease), plus StopWinsBeforeSend: a ptz.stop
//     during validation cancels the move, and one that lands while the move is
//     on the wire (and so may reach the camera first) is followed by the move's
//     own stop after its send.
//
// SPEC STATUS: the four space URIs below are the ones real cameras report in
// their PTZ configurations (default spaces, limit URIs and default speeds), as
// recorded in onvif-go's testing/captures; they were not checked against the
// specification text. The same recordings show cameras reporting the generic
// zoom position range as -1..1 rather than 0..1, which is why every range here
// comes from the camera and none is assumed.
const (
	moveAbsoluteTool = "ptz.move_absolute"
	moveAbsoluteOp   = "AbsoluteMove"

	maxAbsolutePosition  = 1.0
	defaultAbsoluteSpeed = 0.2
	minAbsoluteSpeed     = 0.01
	maxAbsoluteSpeed     = 0.5

	panTiltPositionSpace = "http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace"
	zoomPositionSpace    = "http://www.onvif.org/ver10/tptz/ZoomSpaces/PositionGenericSpace"
	panTiltSpeedSpace    = "http://www.onvif.org/ver10/tptz/PanTiltSpaces/GenericSpeedSpace"
	zoomSpeedSpace       = "http://www.onvif.org/ver10/tptz/ZoomSpaces/ZoomGenericSpeedSpace"
)

// Where a checked bound came from (CheckedRange.Source).
const (
	srcCamera = "camera options"
	srcLimits = "camera configuration limits"
	srcCap    = "server cap"
)

// MoveAbsoluteIn is the input of ptz.move_absolute. WriteBase supplies camera
// and dry_run (default true). Every number is a pointer so absent differs from 0.
type MoveAbsoluteIn struct {
	safety.WriteBase
	Profile string   `json:"profile" jsonschema:"the token of a media profile with has_ptz true; call media.profiles first to get it"`
	Pan     *float64 `json:"pan,omitempty" jsonschema:"target pan position in the ONVIF generic position space, passed together with tilt; it must lie within the limits the camera reports (a dry run lists them) and within -1 to 1, or it is refused, not clamped; omit pan and tilt to leave them as they are"`
	Tilt    *float64 `json:"tilt,omitempty" jsonschema:"target tilt position in the ONVIF generic position space, passed together with pan; it must lie within the limits the camera reports and within -1 to 1, or it is refused, not clamped"`
	Zoom    *float64 `json:"zoom,omitempty" jsonschema:"target zoom position in the ONVIF generic position space; it must lie within the limits the camera reports and within -1 to 1, or it is refused, not clamped; omit to leave zoom as it is"`
	Speed   *float64 `json:"speed,omitempty" jsonschema:"speed in the ONVIF generic speed space, sent for every part that moves; default 0.2, from 0.01 to 0.5, and within the speed range the camera reports; what a value means physically is defined by the camera"`
}

// CheckedRange is one interval a target or speed was checked against.
type CheckedRange struct {
	Min    float64 `json:"min" jsonschema:"lowest accepted value"`
	Max    float64 `json:"max" jsonschema:"highest accepted value"`
	Source string  `json:"source" jsonschema:"what the interval is the intersection of: camera options (the generic space range the camera reports for this profile), camera configuration limits (its configured PTZ limits, when it has any) and server cap (-1 to 1 for positions, 0.01 to 0.5 for speed)"`
}

// AbsoluteLimits are the intervals a call was checked against, for the axes it
// moves only.
type AbsoluteLimits struct {
	Pan   *CheckedRange `json:"pan,omitempty" jsonschema:"accepted pan targets; absent when pan does not move"`
	Tilt  *CheckedRange `json:"tilt,omitempty" jsonschema:"accepted tilt targets; absent when tilt does not move"`
	Zoom  *CheckedRange `json:"zoom,omitempty" jsonschema:"accepted zoom targets; absent when zoom does not move"`
	Speed *CheckedRange `json:"speed,omitempty" jsonschema:"accepted speeds"`
}

// AbsoluteData is what ptz.move_absolute reports, for a dry run and a real call.
type AbsoluteData struct {
	Mode      string         `json:"mode" jsonschema:"always absolute"`
	Executed  bool           `json:"executed" jsonschema:"true only when the move command was sent to the camera; false for a dry run"`
	DryRun    bool           `json:"dry_run" jsonschema:"true when this call only checked the move and sent nothing"`
	Profile   string         `json:"profile" jsonschema:"the profile token the call addressed"`
	Requested Axes           `json:"requested" jsonschema:"the exact target positions sent (or that a real call would send)"`
	Speed     float64        `json:"speed" jsonschema:"the explicit speed sent for every part that moves"`
	SpaceSent string         `json:"space_sent" jsonschema:"the ONVIF generic position and speed space URIs the command carries, so the unit is visible" sanitize:"noclip"` // server constants only
	Limits    AbsoluteLimits `json:"limits" jsonschema:"the intervals the targets and the speed were checked against"`
	// StopStatus is set only when a ptz.stop came while the move was being sent.
	StopStatus string      `json:"stop_status,omitempty" jsonschema:"present only when ptz.stop was called while the move was being sent, so the server sent its own stop after the move: confirmed_idle or sent_unconfirmed, as for ptz.stop"`
	Final      *StatusData `json:"final,omitempty" jsonschema:"the PTZ status read after that stop, same shape as ptz.status; absent otherwise"`
	Note       string      `json:"note" jsonschema:"what happened and what to do next"`
}

func moveAbsoluteSchema() *jsonschema.Schema {
	s, err := jsonschema.For[MoveAbsoluteIn](nil)
	if err != nil {
		panic("tools: ptz.move_absolute input schema: " + err.Error())
	}
	one := 1
	p, ok := s.Properties["profile"]
	if !ok {
		panic("tools: ptz.move_absolute input schema has no property profile")
	}
	p.MinLength = &one
	// No minimum/maximum on the axes or the speed: the SDK would refuse them
	// before the handler with its own generic text, and the camera's own limits
	// are only known to the handler. The handler owns the refusal.
	return s
}

// registerPTZMoveAbsolute registers ptz.move_absolute through GuardedTool as
// RiskWrite (idempotent: repeating it goes to the same target) with
// StopWinsBeforeSend.
//
// onvif-go: (*Client).AbsoluteMove(ctx, profileToken string, position
// *PTZVector, speed *PTZSpeed) error, ptz.go; the limits come from
// (*Client).GetConfigurationOptions (ptz_node.go, unreleased: branch
// feat/ptz-node-options) and (*Client).GetConfiguration, ptz.go.
func registerPTZMoveAbsolute(srv *mcp.Server, d Deps) {
	d.Policy.NoteBounded(moveAbsoluteTool)
	GuardedTool(srv, d, safety.RiskWrite, &mcp.Tool{
		InputSchema: moveAbsoluteSchema(),
		Name:        moveAbsoluteTool,
		Description: "Use this to move a PTZ camera to a target position. Call media.profiles first for a profile with " +
			"has_ptz true. Pass pan and tilt together, and/or zoom, as positions in the ONVIF generic position space. " +
			"Every target is checked against the position limits the camera reports for the profile and against -1 to 1: " +
			"a target outside them is refused, not clamped, and the move is refused outright when the camera reports no " +
			"limits for a requested axis or they cannot be read. What a position means physically is defined by the " +
			"camera. The move always carries an explicit speed in the ONVIF generic speed space: 0.2 unless you pass " +
			"speed, 0.01 to 0.5, and within the speed range the camera reports, so the camera's default speed (which may " +
			"be its maximum) never applies. A camera that ignores the requested space or speed is not detected by this " +
			"server. This tool physically moves the camera and is a dry run by default: with dry_run omitted or true it " +
			"checks the request and reports the limits, the numbers and the spaces it would send, and moves nothing. Pass " +
			"dry_run false to move. A real move is rate limited per camera (shared with the other moves), only works on " +
			"cameras the operator opted in to control, and is never retried. The call returns when the camera answers, " +
			"which does not mean it has arrived: call ptz.status to see where it is, and ptz.stop to stop it; a ptz.stop " +
			"made while this call is still checking cancels it, and one made while it is sending is followed by a stop of " +
			"its own. If a real call times out or faults after the command was " +
			"sent, the camera may or may not have moved: check ptz.status before trying again.",
		Annotations: safety.WriteAnnotations("Move PTZ camera to a position"),
	}, moveAbsoluteRun(d), moveAbsoluteDryRun(d), StopWinsBeforeSend())
}

// absoluteTarget is validated input: panTilt is set when pan and tilt were
// passed, zoom when zoom was, and speed is always set.
type absoluteTarget struct {
	panTilt *[2]float64
	zoom    *float64
	speed   float64
}

func (a absoluteTarget) axes() Axes {
	return relativeVector{panTilt: a.panTilt, zoom: a.zoom}.axes()
}

func fmtNum(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

func invalidAbsolute(camera, msg, hint string) *mcperr.ToolError {
	te := invalid(camera, msg, hint)
	te.Operation = moveAbsoluteOp
	return te
}

// validateAbsolute applies the server caps to the agent's input. It touches no
// camera. -0 becomes 0, NaN and infinities are refused, pan and tilt must come
// together, at least one target must be present, and an omitted speed is the
// default. Out-of-range input is refused, never clamped.
func validateAbsolute(in MoveAbsoluteIn) (absoluteTarget, *mcperr.ToolError) {
	cam := in.Camera
	if in.Profile == "" || len(in.Profile) > maxProfileBytes {
		return absoluteTarget{}, invalidAbsolute(cam, fmt.Sprintf("profile must be a token of 1 to %d bytes", maxProfileBytes), noPTZHint)
	}
	for _, a := range []struct {
		name string
		v    *float64
	}{{"pan", in.Pan}, {"tilt", in.Tilt}, {"zoom", in.Zoom}, {"speed", in.Speed}} {
		if a.v != nil && !finite(*a.v) {
			return absoluteTarget{}, invalidAbsolute(cam, a.name+" must be a finite number",
				"call ptz.move_absolute again with a finite "+a.name+"; a dry run lists the accepted ranges")
		}
	}
	norm := func(name string, v *float64) (*float64, *mcperr.ToolError) {
		if v == nil {
			return nil, nil
		}
		x := *v
		if math.Abs(x) > maxAbsolutePosition {
			return nil, invalidAbsolute(cam,
				fmt.Sprintf("%s %s is outside the allowed range -1 to 1 (source: %s; the generic position space is normalised); it was refused, not clamped",
					name, fmtNum(x), srcCap),
				fmt.Sprintf("call ptz.move_absolute again with %s between -1 and 1, for example %s %g", name, name, math.Copysign(1, x)))
		}
		if x == 0 {
			x = 0 // -0 becomes 0
		}
		return &x, nil
	}
	var out absoluteTarget
	pan, te := norm("pan", in.Pan)
	if te != nil {
		return out, te
	}
	tilt, te := norm("tilt", in.Tilt)
	if te != nil {
		return out, te
	}
	if out.zoom, te = norm("zoom", in.Zoom); te != nil {
		return absoluteTarget{}, te
	}
	switch {
	case (pan == nil) != (tilt == nil):
		return absoluteTarget{}, invalidAbsolute(cam,
			"pan and tilt must be passed together: ONVIF moves them as one pan/tilt position",
			"call ptz.status to read the current pan and tilt, then call ptz.move_absolute again with both, repeating the current value for the one that should stay")
	case pan != nil:
		out.panTilt = &[2]float64{*pan, *tilt}
	}
	if out.panTilt == nil && out.zoom == nil {
		return absoluteTarget{}, invalidAbsolute(cam, "at least one target must be present: pan and tilt together, and/or zoom",
			"call ptz.move_absolute again with pan and tilt, or zoom; ptz.status reports the current position")
	}
	out.speed = defaultAbsoluteSpeed
	if in.Speed != nil {
		out.speed = *in.Speed
		if out.speed < minAbsoluteSpeed || out.speed > maxAbsoluteSpeed {
			return absoluteTarget{}, invalidAbsolute(cam,
				fmt.Sprintf("speed %s is outside the allowed range %g to %g (source: %s, not configurable); it was refused, not clamped",
					fmtNum(out.speed), minAbsoluteSpeed, maxAbsoluteSpeed, srcCap),
				fmt.Sprintf("call ptz.move_absolute again with speed from %g to %g, or omit it for %g", minAbsoluteSpeed, maxAbsoluteSpeed, defaultAbsoluteSpeed))
		}
	}
	return out, nil
}

// interval is a bound being narrowed, with the sources that narrowed it.
type interval struct {
	lo, hi float64
	src    []string
}

func (iv *interval) and(r *onvif.FloatRange, src string) {
	iv.lo, iv.hi = math.Max(iv.lo, r.Min), math.Min(iv.hi, r.Max)
	for _, s := range iv.src {
		if s == src {
			return
		}
	}
	iv.src = append(iv.src, src)
}

func (iv interval) checked() *CheckedRange {
	src := append([]string{}, iv.src...)
	src = append(src, srcCap)
	return &CheckedRange{Min: iv.lo, Max: iv.hi, Source: strings.Join(src, ", ")}
}

// usable reports whether a reported range can bound anything: finite and
// strictly increasing. A zero-width or inverted range is a camera fault.
func usable(r *onvif.FloatRange) bool {
	return r != nil && finite(r.Min) && finite(r.Max) && r.Min < r.Max
}

func unusableLimits(camera, axis, what string) *mcperr.ToolError {
	return &mcperr.ToolError{
		Code: mcperr.CodeDeviceFault, Camera: camera, Operation: moveAbsoluteOp, NotSent: true,
		Message: "the camera reports an unusable " + axis + " range (" + what + "), so ptz.move_absolute cannot check a " +
			axis + " target and refused the move; nothing was sent",
		Hint: "the camera's PTZ limits are inconsistent, so an operator must fix its PTZ configuration; meanwhile use ptz.move_relative or ptz.goto_preset",
	}
}

func noLimits(camera, msg string) *mcperr.ToolError {
	return &mcperr.ToolError{
		Code: mcperr.CodeNotSupported, Camera: camera, Operation: moveAbsoluteOp, NotSent: true,
		Message: msg + ", so ptz.move_absolute refused the move (it never moves to an unchecked target); nothing was sent",
		Hint:    "use ptz.move_relative or ptz.goto_preset on this camera; ptz.move_absolute needs the camera to report its limits",
	}
}

func describeRange(r *onvif.FloatRange) string {
	if r == nil {
		return "none"
	}
	return "min " + fmtNum(r.Min) + ", max " + fmtNum(r.Max)
}

// spaceBound narrows a fresh interval to every reported range of the generic
// space for one axis: ranges are the axis's ranges of the entries whose URI is
// the generic one (nil for an entry that gives none, or gives half of one), and
// found says whether there was any such entry. The schema requires every range,
// so an entry without one is a report that cannot be trusted, even next to one
// that has it.
func spaceBound(camera, axis, space string, ranges []*onvif.FloatRange, found bool, lo, hi float64) (interval, *mcperr.ToolError) {
	iv := interval{lo: lo, hi: hi}
	if !found {
		return iv, noLimits(camera, "the camera reports no "+space+" for "+axis)
	}
	for _, r := range ranges {
		if r == nil {
			return iv, noLimits(camera, "the camera reports its "+space+" without a complete "+axis+" range")
		}
		if !usable(r) {
			return iv, unusableLimits(camera, axis, describeRange(r))
		}
		iv.and(r, srcCamera)
	}
	return iv, nil
}

// configBound narrows iv by the configured limit r of one axis. A limit in a
// space other than the generic one cannot be compared, and a limit element
// without a complete range for the axis cannot be read; both refuse the move.
func configBound(camera, axis, uri, generic string, r *onvif.FloatRange, iv *interval) *mcperr.ToolError {
	if uri != generic {
		return noLimits(camera, "the camera's configuration limits for "+axis+" are in a space this server cannot compare ("+
			clip(redact.Scrub(uri))+")")
	}
	if r == nil {
		return noLimits(camera, "the camera reports configuration limits without a complete "+axis+" range")
	}
	if !usable(r) {
		return unusableLimits(camera, axis, "configuration limits "+describeRange(r))
	}
	iv.and(r, srcLimits)
	return nil
}

// positionBounds computes the interval of every requested axis.
func positionBounds(camera string, tgt absoluteTarget, sp *onvif.PTZSpaces, cfg *onvif.PTZConfiguration) (AbsoluteLimits, *mcperr.ToolError) {
	var lim AbsoluteLimits
	if sp == nil {
		return lim, noLimits(camera, "the camera reports no PTZ spaces or limits for this profile")
	}
	finish := func(axis string, iv interval) (*CheckedRange, *mcperr.ToolError) {
		if iv.lo >= iv.hi {
			return nil, unusableLimits(camera, axis, "the reported ranges do not overlap")
		}
		return iv.checked(), nil
	}
	if tgt.panTilt != nil {
		var xs, ys []*onvif.FloatRange
		found := false
		for _, s := range sp.AbsolutePanTiltPositionSpace {
			if s != nil && s.URI == panTiltPositionSpace {
				found = true
				xs, ys = append(xs, s.XRange), append(ys, s.YRange)
			}
		}
		const name = "generic absolute pan/tilt position space (PositionGenericSpace)"
		pan, te := spaceBound(camera, "pan", name, xs, found, -maxAbsolutePosition, maxAbsolutePosition)
		if te != nil {
			return lim, te
		}
		tilt, te := spaceBound(camera, "tilt", name, ys, found, -maxAbsolutePosition, maxAbsolutePosition)
		if te != nil {
			return lim, te
		}
		if cfg != nil && cfg.PanTiltLimits != nil {
			r := cfg.PanTiltLimits.Range
			if r == nil {
				return lim, noLimits(camera, "the camera reports pan/tilt configuration limits without a range")
			}
			if te := configBound(camera, "pan", r.URI, panTiltPositionSpace, r.XRange, &pan); te != nil {
				return lim, te
			}
			if te := configBound(camera, "tilt", r.URI, panTiltPositionSpace, r.YRange, &tilt); te != nil {
				return lim, te
			}
		}
		if lim.Pan, te = finish("pan", pan); te != nil {
			return lim, te
		}
		if lim.Tilt, te = finish("tilt", tilt); te != nil {
			return lim, te
		}
	}
	if tgt.zoom != nil {
		var xs []*onvif.FloatRange
		found := false
		for _, s := range sp.AbsoluteZoomPositionSpace {
			if s != nil && s.URI == zoomPositionSpace {
				found = true
				xs = append(xs, s.XRange)
			}
		}
		zoom, te := spaceBound(camera, "zoom", "generic absolute zoom position space (PositionGenericSpace)", xs, found,
			-maxAbsolutePosition, maxAbsolutePosition)
		if te != nil {
			return lim, te
		}
		if cfg != nil && cfg.ZoomLimits != nil {
			r := cfg.ZoomLimits.Range
			if r == nil {
				return lim, noLimits(camera, "the camera reports zoom configuration limits without a range")
			}
			if te := configBound(camera, "zoom", r.URI, zoomPositionSpace, r.XRange, &zoom); te != nil {
				return lim, te
			}
		}
		if lim.Zoom, te = finish("zoom", zoom); te != nil {
			return lim, te
		}
	}
	return lim, nil
}

// speedBound computes the speed interval: the camera's generic speed range for
// every part that moves, intersected with the server's speed cap.
func speedBound(camera string, tgt absoluteTarget, sp *onvif.PTZSpaces) (*CheckedRange, *mcperr.ToolError) {
	iv := interval{lo: minAbsoluteSpeed, hi: maxAbsoluteSpeed}
	parts := []struct {
		moves     bool
		part, uri string
		spaces    []*onvif.Space1DDescription
	}{
		{tgt.panTilt != nil, "pan/tilt", panTiltSpeedSpace, sp.PanTiltSpeedSpace},
		{tgt.zoom != nil, "zoom", zoomSpeedSpace, sp.ZoomSpeedSpace},
	}
	var seen []string
	for _, p := range parts {
		if !p.moves {
			continue
		}
		var xs []*onvif.FloatRange
		found := false
		for _, s := range p.spaces {
			if s != nil && s.URI == p.uri {
				found = true
				xs = append(xs, s.XRange)
			}
		}
		if !found || slices.Contains(xs, nil) {
			return nil, noLimits(camera, "the camera reports no generic "+p.part+" speed space with a complete range; this server "+
				"always sends an explicit speed and will not leave the camera at its default speed, which may be its maximum")
		}
		for _, r := range xs {
			if !usable(r) {
				return nil, unusableLimits(camera, p.part+" speed", describeRange(r))
			}
			iv.and(r, srcCamera)
			seen = append(seen, describeRange(r))
		}
	}
	if iv.lo > iv.hi {
		return nil, noLimits(camera, "the camera's speed range ("+strings.Join(seen, "; ")+") has no value from "+
			fmtNum(minAbsoluteSpeed)+" to "+fmtNum(maxAbsoluteSpeed)+", the server's speed cap")
	}
	return iv.checked(), nil
}

// outside is the refusal for a value outside its checked interval. It names the
// field, the interval, its source and a corrected call.
func outside(camera, field string, v float64, r *CheckedRange) *mcperr.ToolError {
	if r == nil {
		// Unreachable: planAbsolute fills every interval it checks. Fail closed.
		return noLimits(camera, "no checked "+field+" range is available")
	}
	nearest := math.Min(math.Max(v, r.Min), r.Max)
	return invalidAbsolute(camera,
		fmt.Sprintf("%s %s is outside the range this camera accepts, %s to %s (source: %s); it was refused, not clamped",
			field, fmtNum(v), fmtNum(r.Min), fmtNum(r.Max), r.Source),
		fmt.Sprintf("call ptz.move_absolute again with %s from %s to %s, for example %s %s",
			field, fmtNum(r.Min), fmtNum(r.Max), field, fmtNum(nearest)))
}

// checkTarget compares the validated target and speed with the limits.
func checkTarget(camera string, tgt absoluteTarget, lim AbsoluteLimits) *mcperr.ToolError {
	in := func(v float64, r *CheckedRange) bool { return r != nil && v >= r.Min && v <= r.Max }
	if tgt.panTilt != nil {
		if !in(tgt.panTilt[0], lim.Pan) {
			return outside(camera, "pan", tgt.panTilt[0], lim.Pan)
		}
		if !in(tgt.panTilt[1], lim.Tilt) {
			return outside(camera, "tilt", tgt.panTilt[1], lim.Tilt)
		}
	}
	if tgt.zoom != nil && !in(*tgt.zoom, lim.Zoom) {
		return outside(camera, "zoom", *tgt.zoom, lim.Zoom)
	}
	if !in(tgt.speed, lim.Speed) {
		return outside(camera, "speed", tgt.speed, lim.Speed)
	}
	return nil
}

// limitsUnreadable marks a failed limit read as a refusal that sent nothing.
func limitsUnreadable(te *mcperr.ToolError) *mcperr.ToolError {
	te.NotSent = true
	te.Hint = strings.TrimSpace(te.Hint + " ptz.move_absolute refused the move because the camera's PTZ limits could not " +
		"be read; it never moves to an unchecked target. Retry if the failure was transient, or use ptz.move_relative or ptz.goto_preset.")
	return te
}

// absolutePlan is a validated absolute move: the profile carries PTZ, and every
// requested target and the speed lie within the camera's reported limits.
type absolutePlan struct {
	c    *onvif.Client
	tgt  absoluteTarget
	data AbsoluteData
}

// planAbsolute is the validation both the dry run and the real call perform, so
// a dry run tells the truth about what a real call would do. It sends only
// reads and never reads a position.
//
// onvif-go calls: (*Client).GetProfiles, media.go; (*Client).GetConfigurationOptions,
// ptz_node.go; (*Client).GetConfiguration, ptz.go.
func planAbsolute(ctx context.Context, d Deps, in MoveAbsoluteIn) (*absolutePlan, *mcperr.ToolError) {
	safety.NoteTarget(ctx, in.Profile)
	tgt, te := validateAbsolute(in)
	if te != nil {
		return nil, te
	}
	ax := tgt.axes()
	speed := tgt.speed
	safety.NoteMotion(ctx, safety.MotionAudit{Mode: "absolute", Pan: ax.Pan, Tilt: ax.Tilt, Zoom: ax.Zoom, Speed: &speed})

	c, te := d.client(ctx, in.Camera, moveAbsoluteOp)
	if te != nil {
		return nil, notSent(te)
	}
	profiles, err := c.GetProfiles(ctx)
	if err != nil {
		return nil, notSent(mcperr.FromError(err, in.Camera, "GetProfiles"))
	}
	prof := findProfile(profiles, in.Profile)
	if prof == nil {
		return nil, invalidAbsolute(in.Camera, "the camera has no media profile with that token",
			"profiles on this camera: "+listProfiles(profiles)+"; pass the token of one whose has_ptz is true as profile")
	}
	if prof.PTZConfiguration == nil || prof.PTZConfiguration.Token == "" {
		return nil, &mcperr.ToolError{
			Code: mcperr.CodeNotSupported, Camera: in.Camera, Operation: moveAbsoluteOp, NotSent: true,
			Message: "that profile carries no PTZ configuration, so it cannot be moved",
			Hint:    noPTZHint,
		}
	}
	tok := prof.PTZConfiguration.Token
	opts, err := c.GetConfigurationOptions(ctx, tok)
	if err != nil {
		return nil, limitsUnreadable(mcperr.FromError(err, in.Camera, "GetConfigurationOptions"))
	}
	cfg, err := c.GetConfiguration(ctx, tok)
	if err != nil {
		return nil, limitsUnreadable(mcperr.FromError(err, in.Camera, "GetConfiguration"))
	}
	lim, te := positionBounds(in.Camera, tgt, opts.Spaces, cfg)
	if te != nil {
		return nil, te
	}
	if lim.Speed, te = speedBound(in.Camera, tgt, opts.Spaces); te != nil {
		return nil, te
	}
	if te := checkTarget(in.Camera, tgt, lim); te != nil {
		return nil, te
	}
	return &absolutePlan{c: c, tgt: tgt, data: AbsoluteData{
		Mode:      "absolute",
		Profile:   clip(redact.Scrub(prof.Token)),
		Requested: ax,
		Speed:     tgt.speed,
		SpaceSent: absoluteSpaceSent(tgt),
		Limits:    lim,
	}}, nil
}

func absoluteSpaceSent(t absoluteTarget) string {
	var pos, spd []string
	if t.panTilt != nil {
		pos = append(pos, panTiltPositionSpace+" (pan, tilt)")
		spd = append(spd, panTiltSpeedSpace+" (pan, tilt)")
	}
	if t.zoom != nil {
		pos = append(pos, zoomPositionSpace+" (zoom)")
		spd = append(spd, zoomSpeedSpace+" (zoom)")
	}
	return "position: " + strings.Join(pos, "; ") + "; speed: " + strings.Join(spd, "; ")
}

func absoluteSummary(p *absolutePlan) string {
	a := p.data.Requested
	return "absolute move to " + fmtPos(a.Pan, a.Tilt, a.Zoom) + " at speed " + fmtNum(p.data.Speed)
}

func moveAbsoluteDryRun(d Deps) mcp.ToolHandlerFor[MoveAbsoluteIn, mcperr.Out[AbsoluteData]] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in MoveAbsoluteIn) (*mcp.CallToolResult, mcperr.Out[AbsoluteData], error) {
		planCtx, cancel := wholeCall(ctx, d, in.Camera)
		defer cancel()
		plan, te := planAbsolute(planCtx, d, in)
		if te != nil {
			return fail[AbsoluteData](te)
		}
		if te := checkBudgetFor(ctx, planCtx, in.Camera, moveAbsoluteOp); te != nil {
			return fail[AbsoluteData](te)
		}
		plan.data.DryRun = true
		plan.data.Note = "Dry run: nothing was sent and the camera did not move; limits shows the ranges checked. " +
			"To move it, call ptz.move_absolute again with the same arguments and dry_run false."
		return text("Dry run, camera not moved; would send " + absoluteSummary(plan) + ". Pass dry_run false to move."),
			mcperr.OK(plan.data), nil
	}
}

// absoluteFaultHint is added when AbsoluteMove is answered with a SOAP fault.
const absoluteFaultHint = "The camera answered with a SOAP fault; if it names an unsupported space, position or speed, the camera rejected the explicit generic Space, the target or the speed. This server never resends without them; report the fault to the operator."

// moveAbsoluteRun validates exactly as the dry run does, gives way to a
// ptz.stop made meanwhile, then sends AbsoluteMove once with explicit generic
// spaces and an explicit speed. There is no retry: after a timeout the camera
// may already be moving.
//
// onvif-go: (*Client).AbsoluteMove(ctx, profileToken string, position
// *PTZVector, speed *PTZSpeed) error, ptz.go; both vectors are written with
// tt-qualified PanTilt and Zoom (convertToPTZVectorXML, convertToPTZSpeedXML).
func moveAbsoluteRun(d Deps) mcp.ToolHandlerFor[MoveAbsoluteIn, mcperr.Out[AbsoluteData]] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in MoveAbsoluteIn) (*mcp.CallToolResult, mcperr.Out[AbsoluteData], error) {
		planCtx, cancel := wholeCall(ctx, d, in.Camera)
		defer cancel()
		plan, te := planAbsolute(planCtx, d, in)
		if te != nil {
			return fail[AbsoluteData](te)
		}
		if te := checkBudgetFor(ctx, planCtx, in.Camera, moveAbsoluteOp); te != nil {
			return fail[AbsoluteData](te)
		}
		lease := safety.LeaseFrom(ctx)
		if lease == nil {
			// Unreachable through the guard, which grants every real write a lease.
			return fail[AbsoluteData](&mcperr.ToolError{
				Code: mcperr.CodeInternal, Camera: in.Camera, Operation: moveAbsoluteOp, NotSent: true,
				Message: "the call holds no device lease, so the move is refused",
				Hint:    misconfiguredTool,
			})
		}
		// The last point before the command leaves. A stop that comes after this
		// check races the request on the wire; it is answered after the send.
		if isClosed(lease.Interrupted()) {
			return fail[AbsoluteData](&mcperr.ToolError{
				Code: mcperr.CodeBlockedByPolicy, Camera: in.Camera, Operation: moveAbsoluteOp, NotSent: true,
				Message: "ptz.stop was called for this camera while the move was being checked, so nothing was sent",
				Hint:    "the stop wins; call ptz.move_absolute again if the camera should still move",
			})
		}
		pos, spd := &onvif.PTZVector{}, &onvif.PTZSpeed{}
		if t := plan.tgt.panTilt; t != nil {
			pos.PanTilt = &onvif.Vector2D{X: t[0], Y: t[1], Space: panTiltPositionSpace}
			spd.PanTilt = &onvif.Vector2D{X: plan.tgt.speed, Y: plan.tgt.speed, Space: panTiltSpeedSpace}
		}
		if z := plan.tgt.zoom; z != nil {
			pos.Zoom = &onvif.Vector1D{X: *z, Space: zoomPositionSpace}
			spd.Zoom = &onvif.Vector1D{X: plan.tgt.speed, Space: zoomSpeedSpace}
		}
		sendErr := plan.c.AbsoluteMove(ctx, in.Profile, pos, spd)
		// A stop made while the move was on the wire may have reached the camera
		// first and been overtaken by it, so the move stops the camera itself.
		var after *motionStop
		if isClosed(lease.Interrupted()) {
			s := stopMotion(ctx, plan.c, in.Camera, in.Profile)
			after = &s
		}
		if after != nil && after.status == stopFailed {
			te := *after.te
			te.Camera, te.Operation, te.Retryable = in.Camera, moveAbsoluteOp, false
			te.Message = "ptz.stop was called while the absolute move was being sent, and the server could not deliver its " +
				"own stop after it: " + after.te.Message
			te.Hint = "call ptz.stop now and repeat until it succeeds, then check ptz.status"
			return fail[AbsoluteData](&te)
		}
		if sendErr != nil {
			// The request left the server, so the outcome is unknown: the guard adds
			// the may-or-may-not-have-moved hint and clears retryable.
			te := mcperr.FromError(sendErr, in.Camera, moveAbsoluteOp)
			if te.SOAP != nil {
				te.Hint = strings.TrimSpace(te.Hint + " " + absoluteFaultHint)
			}
			if after != nil {
				te.Message += "; ptz.stop was called meanwhile, and the server sent its own stop after the move: " + after.status
			}
			return fail[AbsoluteData](te)
		}
		plan.data.Executed = true
		if after != nil {
			plan.data.StopStatus = after.status
			plan.data.Final = after.final
			plan.data.Note = "ptz.stop was called while this move was being sent, so the server sent its own stop after it (" +
				after.status + "). The camera may have moved part of the way: check ptz.status."
			return text("Absolute move sent and then stopped (" + after.status + "): check ptz.status."), mcperr.OK(plan.data), nil
		}
		plan.data.Note = "Command accepted, not 'arrived': the camera may still be moving. Call ptz.status after a second; " +
			"ptz.stop stops it."
		return text("Absolute move sent; " + absoluteSummary(plan) + ". It may still be moving: check ptz.status."),
			mcperr.OK(plan.data), nil
	}
}
