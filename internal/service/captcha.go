package service

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"os"
	"strconv"
	"strings"
)

type CaptchaResult struct {
	// Text is the session secret. It bundles both challenge answers as
	// "<svgAnswer>|<altAnswer>" so either the visual or the non-visual answer
	// is accepted. It is never sent to the client.
	Text string `json:"-"`
	Data string `json:"data"` // SVG string (visual challenge)
	// Question is a plain-text arithmetic challenge shown alongside the SVG as
	// a non-visual alternative for users who cannot see the image (WCAG 1.1.1).
	Question string `json:"question"`
}

// captchaChars is the visual challenge's alphabet: upper-case letters and
// digits with a stroke glyph in captchaGlyphs, minus the pairs that read
// alike once distorted (I/1, O/0, S/5, Z/2, B/8, G/6, A/4). Answers are compared
// case-insensitively, so lower-case adds nothing.
const captchaChars = "CDEFHJKLMNPQRTUVWXY23456789"

// numberWords maps small integers to their English spelling so the non-visual
// challenge reads naturally to a screen reader ("What is four plus three?").
var numberWords = []string{
	"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
	"ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen",
	"seventeen", "eighteen",
}

func numberWord(n int) string {
	if n >= 0 && n < len(numberWords) {
		return numberWords[n]
	}
	return strconv.Itoa(n)
}

// GenerateCaptcha creates a visual SVG captcha plus a non-visual text challenge.
// Both answers are bundled into the session secret (Text) and VerifyCaptcha
// accepts either, so blind users who cannot read the distorted SVG can solve
// the spoken-word arithmetic question instead.
func GenerateCaptcha() CaptchaResult {
	text := randomString(5)
	svg := renderCaptchaSVG(text)
	question, altAnswer := generateAltChallenge()
	return CaptchaResult{
		Text:     text + "|" + altAnswer,
		Data:     svg,
		Question: question,
	}
}

// generateAltChallenge builds a simple "What is A plus B?" question with the
// operands spelled out, returning the question text and the numeric answer.
func generateAltChallenge() (question, answer string) {
	a := randInt(1, 10)
	b := randInt(1, 10)
	question = fmt.Sprintf("What is %s plus %s?", numberWord(a), numberWord(b))
	return question, strconv.Itoa(a + b)
}

// VerifyCaptcha reports whether userAnswer solves either challenge encoded in
// the session secret: the visual SVG text (case-insensitive) or the non-visual
// arithmetic answer (accepted as digits "7" or the spelled word "seven").
// When CAPTCHA_BYPASS=true (E2E test mode), any non-empty answer passes.
//
// A blank answer never passes. It is trimmed before that check, not after:
// comparing a whitespace-only answer, trimmed to "", against a token whose
// visual half is empty (a "|7" token) used to accept it. Found by
// FuzzVerifyCaptcha; GenerateCaptcha never issues such a token, so this is
// hardening rather than a reachable bypass.
func VerifyCaptcha(sessionAnswer, userAnswer string) bool {
	userAnswer = strings.TrimSpace(userAnswer)
	if sessionAnswer == "" || userAnswer == "" {
		return false
	}
	if os.Getenv("CAPTCHA_BYPASS") == "true" {
		return true
	}
	svgAnswer, altAnswer := splitCaptchaToken(sessionAnswer)
	if strings.EqualFold(strings.TrimSpace(svgAnswer), userAnswer) {
		return true
	}
	return altAnswer != "" && matchesAltAnswer(altAnswer, userAnswer)
}

// splitCaptchaToken separates the bundled session secret into its visual and
// non-visual answers. Tokens issued before the non-visual challenge existed
// carry no separator and are treated as visual-only.
func splitCaptchaToken(token string) (svgAnswer, altAnswer string) {
	if i := strings.IndexByte(token, '|'); i >= 0 {
		return token[:i], token[i+1:]
	}
	return token, ""
}

// matchesAltAnswer accepts the arithmetic answer either as digits ("7") or as
// the spelled-out word ("seven"), case-insensitively.
func matchesAltAnswer(altAnswer, userAnswer string) bool {
	u := strings.TrimSpace(userAnswer)
	if u == "" {
		return false
	}
	if u == strings.TrimSpace(altAnswer) {
		return true
	}
	if n, err := strconv.Atoi(strings.TrimSpace(altAnswer)); err == nil {
		return strings.EqualFold(u, numberWord(n))
	}
	return false
}

func randomString(n int) string {
	result := make([]byte, n)
	for i := range result {
		idx, _ := rand.Int(rand.Reader, big.NewInt(int64(len(captchaChars))))
		result[i] = captchaChars[idx.Int64()]
	}
	return string(result)
}

// captchaGlyphs is a small stroke font for the visual challenge, one entry
// per character of captchaChars: each glyph is a list of polylines on a 4x6
// grid (x right, y down). The answer is drawn as <path> outlines, never as
// <text>: a text node carries the answer in plain characters, so a one-line
// regex over the SVG solved the old captcha. Each glyph is then individually
// rotated, sheared, scaled and jittered point by point, drawn in random
// order and interleaved with stroke-alike decoy curves, so recovering the
// answer takes real image recognition rather than parsing.
//
// This is a speed bump, not the defence: the per-IP rate limiters (which key
// IPv6 by /64) and the server-side login-failure counters are what bound
// automated attempts. The arithmetic question next to the image is plain text
// on purpose, for people who cannot see the image (WCAG 1.1.1).
var captchaGlyphs = map[byte][][][2]float64{
	'C': {{{4, 1}, {3, 0}, {1, 0}, {0, 1}, {0, 5}, {1, 6}, {3, 6}, {4, 5}}},
	'D': {{{0, 0}, {0, 6}, {3, 6}, {4, 5}, {4, 1}, {3, 0}, {0, 0}}},
	'E': {{{4, 0}, {0, 0}, {0, 6}, {4, 6}}, {{0, 3}, {3, 3}}},
	'F': {{{4, 0}, {0, 0}, {0, 6}}, {{0, 3}, {3, 3}}},
	'H': {{{0, 0}, {0, 6}}, {{4, 0}, {4, 6}}, {{0, 3}, {4, 3}}},
	'J': {{{4, 0}, {4, 5}, {3, 6}, {1, 6}, {0, 5}}},
	'K': {{{0, 0}, {0, 6}}, {{4, 0}, {0, 3.5}}, {{1.3, 2.7}, {4, 6}}},
	'L': {{{0, 0}, {0, 6}, {4, 6}}},
	'M': {{{0, 6}, {0, 0}, {2, 3}, {4, 0}, {4, 6}}},
	'N': {{{0, 6}, {0, 0}, {4, 6}, {4, 0}}},
	'P': {{{0, 6}, {0, 0}, {3, 0}, {4, 1}, {4, 2}, {3, 3}, {0, 3}}},
	'Q': {{{1, 0}, {3, 0}, {4, 1}, {4, 5}, {3, 6}, {1, 6}, {0, 5}, {0, 1}, {1, 0}}, {{2.5, 4.5}, {4, 6.2}}},
	'R': {{{0, 6}, {0, 0}, {3, 0}, {4, 1}, {4, 2}, {3, 3}, {0, 3}}, {{2, 3}, {4, 6}}},
	'T': {{{0, 0}, {4, 0}}, {{2, 0}, {2, 6}}},
	'U': {{{0, 0}, {0, 5}, {1, 6}, {3, 6}, {4, 5}, {4, 0}}},
	'V': {{{0, 0}, {2, 6}, {4, 0}}},
	'W': {{{0, 0}, {1, 6}, {2, 3}, {3, 6}, {4, 0}}},
	'X': {{{0, 0}, {4, 6}}, {{4, 0}, {0, 6}}},
	'Y': {{{0, 0}, {2, 3}, {4, 0}}, {{2, 3}, {2, 6}}},
	'2': {{{0, 1}, {1, 0}, {3, 0}, {4, 1}, {4, 2}, {0, 6}, {4, 6}}},
	'3': {{{0, 1}, {1, 0}, {3, 0}, {4, 1}, {4, 2}, {3, 3}, {1.5, 3}}, {{3, 3}, {4, 4}, {4, 5}, {3, 6}, {1, 6}, {0, 5}}},
	'4': {{{3, 6}, {3, 0}, {0, 4}, {4, 4}}},
	'5': {{{4, 0}, {0, 0}, {0, 3}, {3, 3}, {4, 4}, {4, 5}, {3, 6}, {1, 6}, {0, 5}}},
	'6': {{{4, 1}, {3, 0}, {1, 0}, {0, 1}, {0, 5}, {1, 6}, {3, 6}, {4, 5}, {4, 4}, {3, 3}, {0, 3}}},
	'7': {{{0, 0}, {4, 0}, {1.5, 6}}},
	'8': {{{1, 3}, {0, 2}, {0, 1}, {1, 0}, {3, 0}, {4, 1}, {4, 2}, {3, 3}, {1, 3}, {0, 4}, {0, 5}, {1, 6}, {3, 6}, {4, 5}, {4, 4}, {3, 3}}},
	'9': {{{4, 3}, {1, 3}, {0, 2}, {0, 1}, {1, 0}, {3, 0}, {4, 1}, {4, 5}, {3, 6}, {1, 6}, {0, 5}}},
}

// randFloat returns a uniformly random float in [min, max).
func randFloat(min, max float64) float64 {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000))
	return min + (max-min)*float64(n.Int64())/1_000_000
}

const (
	captchaWidth  = 150
	captchaHeight = 50
)

var captchaInk = []string{"#e2e8f0", "#93c5fd", "#c4b5fd", "#fca5a5", "#86efac", "#fcd34d"}

// glyphPaths draws one character centred on (cx, cy) as path elements.
func glyphPaths(ch byte, cx, cy float64) []string {
	strokes := captchaGlyphs[ch]
	scale := randFloat(3.6, 4.6)                 // px per grid unit
	angle := randFloat(-0.35, 0.35)              // radians, about +-20 degrees
	shear := randFloat(-0.35, 0.35)              // horizontal shear
	sx, sy := scale*randFloat(0.85, 1.15), scale // independent x squash
	cos, sin := math.Cos(angle), math.Sin(angle)
	width := randFloat(1.8, 3.0)
	ink := captchaInk[randInt(0, len(captchaInk))]

	out := make([]string, 0, len(strokes))
	for _, stroke := range strokes {
		var d strings.Builder
		for i, pt := range stroke {
			// Centre the 4x6 grid, jitter the point, shear, scale, rotate.
			x := pt[0] - 2 + randFloat(-0.3, 0.3)
			y := pt[1] - 3 + randFloat(-0.3, 0.3)
			x += shear * y
			x, y = x*sx, y*sy
			x, y = x*cos-y*sin+cx, x*sin+y*cos+cy
			cmd := "L"
			if i == 0 {
				cmd = "M"
			}
			fmt.Fprintf(&d, "%s%.1f %.1f", cmd, x, y)
		}
		out = append(out, fmt.Sprintf(
			`<path d="%s" fill="none" stroke="%s" stroke-width="%.1f" stroke-linecap="round" stroke-linejoin="round"/>`,
			d.String(), ink, width))
	}
	return out
}

// decoyPath is a random curve drawn like a glyph stroke, through the band the
// characters occupy, so strokes cannot be told apart by style.
func decoyPath() string {
	x0, x1 := randFloat(0, 30), randFloat(120, captchaWidth)
	return fmt.Sprintf(
		`<path d="M%.1f %.1f C%.1f %.1f %.1f %.1f %.1f %.1f" fill="none" stroke="%s" stroke-width="%.1f" stroke-linecap="round"/>`,
		x0, randFloat(10, 40),
		randFloat(30, 75), randFloat(5, 45),
		randFloat(75, 120), randFloat(5, 45),
		x1, randFloat(10, 40),
		captchaInk[randInt(0, len(captchaInk))], randFloat(1.0, 1.8))
}

func renderCaptchaSVG(text string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">`,
		captchaWidth, captchaHeight, captchaWidth, captchaHeight)
	fmt.Fprintf(&sb, `<rect width="%d" height="%d" fill="#1a1a2e"/>`, captchaWidth, captchaHeight)

	// Background speckle.
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&sb, `<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s"/>`,
			randFloat(0, captchaWidth), randFloat(0, captchaHeight), randFloat(0.5, 1.6),
			captchaInk[randInt(0, len(captchaInk))])
	}

	// Glyph strokes and decoys, shuffled together so document order says
	// nothing about which stroke belongs to which character, or in what order.
	var elems []string
	spacing := float64(captchaWidth) / float64(len(text)+1)
	for i := 0; i < len(text); i++ {
		cx := spacing*float64(i+1) + randFloat(-3, 3)
		cy := float64(captchaHeight)/2 + randFloat(-4, 4)
		elems = append(elems, glyphPaths(text[i], cx, cy)...)
	}
	for i := 0; i < 4; i++ {
		elems = append(elems, decoyPath())
	}
	for i := len(elems) - 1; i > 0; i-- {
		j := randInt(0, i+1)
		elems[i], elems[j] = elems[j], elems[i]
	}
	for _, e := range elems {
		sb.WriteString(e)
	}

	sb.WriteString(`</svg>`)
	return sb.String()
}

func randInt(min, max int) int {
	if min >= max {
		return min
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(max-min)))
	return min + int(n.Int64())
}
