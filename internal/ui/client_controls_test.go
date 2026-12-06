// Package ui holds no production code. It exists to host build-time assertions
// about the TypeScript client that Go's test runner can enforce, so they ride
// the existing `go test ./...` CI job instead of needing a JS lint toolchain
// this repo does not otherwise have. internal/config/readme_env_test.go does
// the same thing for the README's environment-variable table.
package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// clientSrc is the tree these assertions read, relative to this package.
var clientSrc = filepath.Join("..", "..", "client", "src")

// sharedUIDir is exempt: it is where the replacement primitives live, and
// select.tsx has to be allowed to describe the native element it replaces.
var sharedUIDir = filepath.Join("components", "ui")

// blockComment and lineComment strip commentary before scanning for elements.
//
// Both are needed for correctness, not tidiness. MacroSettings.tsx documents
// the control it used to have ("Was a real <select> with opacity:0 ...") inside
// a JSX comment, and select.tsx's doc comment necessarily names the element it
// replaces. A scan that skipped this step would fail on prose.
//
// lineComment deliberately refuses to match a "//" preceded by a colon so that
// a URL in a string ("https://...") does not swallow the rest of its line. The
// residual risk is a bare "//" inside a string literal, which would truncate
// that line early — a false negative (a missed violation), never a false
// positive (a wrongly failed build). That asymmetry is the right one here.
var (
	blockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineComment  = regexp.MustCompile(`(^|[^:])//[^\n]*`)
)

// nativeSelect matches an opening native <select> tag. The trailing class keeps
// it from firing on a component whose name merely starts with "select"; React
// components are capitalised, so <Select> never collides with this.
var nativeSelect = regexp.MustCompile(`<select[\s/>]`)

// stripComments blanks commentary so only executable JSX is scanned.
//
// Comments are replaced by the newlines they spanned rather than deleted, so
// offsets after a multi-line comment still map to their original line. Deleting
// outright would report violations at the wrong line number.
func stripComments(src string) string {
	src = blockComment.ReplaceAllStringFunc(src, func(m string) string {
		return strings.Repeat("\n", strings.Count(m, "\n"))
	})
	// The leading capture is the character before "//"; it is part of the match
	// and has to survive. Line comments cannot span newlines, so none are lost.
	return lineComment.ReplaceAllStringFunc(src, func(m string) string {
		if len(m) > 0 && m[0] != '/' {
			return m[:1]
		}
		return ""
	})
}

// findNativeSelects returns the 1-based line numbers of native <select> tags in
// src, ignoring any inside comments.
//
// The scan runs over the whole source rather than line by line: an opening tag
// is routinely broken across lines ("<select\n  value={v}>"), and a per-line
// match cannot see the whitespace that follows the tag name.
func findNativeSelects(src string) []int {
	stripped := stripComments(src)
	var lines []int
	for _, loc := range nativeSelect.FindAllStringIndex(stripped, -1) {
		lines = append(lines, strings.Count(stripped[:loc[0]], "\n")+1)
	}
	return lines
}

// TestClientUsesTheSharedSelect enforces CLAUDE.md's "Never use a native
// <select>" rule, which until now was documentation with nothing behind it.
//
// The API token expiry field (#456) sat rendering an unthemed OS dropdown in
// the middle of a themed form until somebody happened to look at it. A native
// <select> opens an OS popup that ignores the dark theme entirely, so the
// failure is invisible to every other test in the suite — it type-checks, it
// renders, it even works. Only a human eye or this test catches it.
func TestClientUsesTheSharedSelect(t *testing.T) {
	type violation struct {
		file string
		line int
	}
	var found []violation
	scanned := 0

	err := filepath.WalkDir(clientSrc, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if filepath.Ext(path) != ".tsx" {
			return nil
		}
		rel, relErr := filepath.Rel(clientSrc, path)
		if relErr != nil {
			return relErr
		}
		if strings.HasPrefix(rel, sharedUIDir+string(filepath.Separator)) {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		scanned++
		for _, line := range findNativeSelects(string(src)) {
			found = append(found, violation{file: filepath.ToSlash(filepath.Join("client", "src", rel)), line: line})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", clientSrc, err)
	}

	// Without this the test passes loudly for the wrong reason: a moved client
	// directory or a renamed extension would scan nothing and report success.
	if scanned == 0 {
		t.Fatalf("scanned no .tsx files under %s — this test is not reading real code", clientSrc)
	}

	sort.Slice(found, func(i, j int) bool {
		if found[i].file != found[j].file {
			return found[i].file < found[j].file
		}
		return found[i].line < found[j].line
	})
	for _, v := range found {
		t.Errorf("%s:%d uses a native <select>; use the Radix Select in "+
			"client/src/components/ui/select.tsx instead (see CLAUDE.md). A native "+
			"<select> renders an OS popup that ignores the dark theme.", v.file, v.line)
	}
}

// TestNativeSelectDetection pins the matcher's behaviour with inline fixtures.
//
// This is the safeguard that keeps the guard above meaningful. There is no
// longer a single real native <select> anywhere in the client, so the guard
// passes on an empty result set and would go on passing if the matcher silently
// broke. These cases fail instead.
func TestNativeSelectDetection(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want bool
	}{
		{"plain element", "<select value={v}>", true},
		{"self closing", "<select/>", true},
		{"newline after tag", "<select\n  value={v}>", true},
		{"radix component", "<Select value={v}>", false},
		{"jsx block comment", "{/* Was a real <select> with opacity:0 */}", false},
		{"doc comment", "/**\n * a button instead of a native <select>, so this\n */", false},
		{"line comment", "// TODO: replace the <select> here", false},
		{"url on the line survives", `const u = "https://x.dev"; <select>`, true},
		{"prefixed identifier", "<selectable />", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := len(findNativeSelects(tc.src)) > 0
			if got != tc.want {
				t.Errorf("findNativeSelects(%q) found=%v, want %v\nafter stripping comments: %q",
					tc.src, got, tc.want, stripComments(tc.src))
			}
		})
	}
}

// TestReportedLineSurvivesComments pins the line numbers the guard reports.
//
// Blanking a comment instead of deleting it is what keeps these honest; an
// earlier draft deleted comments outright and pointed at the wrong line in any
// file with a licence header or a multi-line doc comment above the offence.
func TestReportedLineSurvivesComments(t *testing.T) {
	src := "import x from 'y'\n/**\n * a doc comment\n * spanning lines\n */\nconst A = () => <select />\n"
	got := findNativeSelects(src)
	want := []int{6}
	if len(got) != len(want) || got[0] != want[0] {
		t.Errorf("findNativeSelects reported lines %v, want %v", got, want)
	}
}

// TestClientSrcIsWhereWeThinkItIs fails with a clear message if the tree moves,
// rather than letting the guard above degrade into a no-op.
func TestClientSrcIsWhereWeThinkItIs(t *testing.T) {
	info, err := os.Stat(filepath.Join(clientSrc, sharedUIDir, "select.tsx"))
	if err != nil {
		t.Fatalf("the shared Select primitive is missing from %s: %v\n%s",
			filepath.Join(clientSrc, sharedUIDir), err,
			fmt.Sprintf("if the client moved, update clientSrc in %s", "internal/ui/client_controls_test.go"))
	}
	if info.IsDir() {
		t.Fatal("select.tsx is a directory")
	}
}

// hueLiteral matches a colour that bypasses the theme tokens: a hex literal,
// rgb()/rgba(), a Tailwind palette colour, the retired display font or the
// retired .surface class. Colour itself is fine as long as it is a token
// (`primary`, `success`, `warning`, `destructive`, `macro-*`, `chart-*`, ...):
// tokens are what give it a light and a dark value. See CLAUDE.md "Theme".
var hueLiteral = regexp.MustCompile(
	`#[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?\b|\[#[0-9a-fA-F]{3,4}\]|rgba?\(|` +
		`\b(?:bg|text|border|ring|fill|stroke|from|via|to|outline|shadow|decoration)-` +
		`(?:white|black|slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)\b|` +
		`\bfont-display\b|\bsurface\b`)

// themeTokenAllowlist names the only files outside components/ui/ that may
// hold a literal colour, each with the reason it has to.
var themeTokenAllowlist = map[string]string{
	"lib/theme.ts": "writes the <meta name=theme-color> values (#ffffff, and #1a1a1a as the " +
		"fallback for --dark-base); " +
		"the browser chrome reads a literal colour, not a CSS variable",
	"pages/Settings/TwoFactorSettings.tsx": "the 2FA QR code must stay dark-on-light " +
		"in dark mode too, or authenticator apps cannot scan it",
}

// findHueLiterals returns the 1-based lines of src that hold a hue literal,
// ignoring comments.
func findHueLiterals(src string) []int {
	var lines []int
	for i, line := range strings.Split(stripComments(src), "\n") {
		if hueLiteral.MatchString(line) {
			lines = append(lines, i+1)
		}
	}
	return lines
}

// isClientSource reports whether rel (relative to client/src) is production
// TypeScript the guards below should read. Tests are skipped: they pin literal
// values (theme.test.ts asserts the #ffffff/#000000 theme-color) and render
// nothing a user sees.
func isClientSource(rel string) bool {
	ext := filepath.Ext(rel)
	if ext != ".ts" && ext != ".tsx" {
		return false
	}
	base := filepath.Base(rel)
	return !strings.Contains(base, ".test.") && !strings.HasSuffix(base, ".d.ts") &&
		!strings.HasPrefix(filepath.ToSlash(rel), "test/")
}

// walkClientSource calls fn for every production source file under client/src
// except the shared primitives, and fails the test if it found none.
func walkClientSource(t *testing.T, fn func(rel, src string)) {
	t.Helper()
	scanned := 0
	err := filepath.WalkDir(clientSrc, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, relErr := filepath.Rel(clientSrc, path)
		if relErr != nil {
			return relErr
		}
		if !isClientSource(rel) || strings.HasPrefix(rel, sharedUIDir+string(filepath.Separator)) {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		scanned++
		fn(filepath.ToSlash(rel), string(src))
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", clientSrc, err)
	}
	if scanned == 0 {
		t.Fatalf("scanned no .ts/.tsx files under %s — this test is not reading real code", clientSrc)
	}
}

// TestClientUsesThemeTokens keeps every colour on the theme tokens, so each one
// has a light and a dark value. A hex or palette class slipped into a page
// renders fine in one theme and passes every behavioural test, which is how
// the pre-redesign UI ended up with eleven ad-hoc accent colours.
func TestClientUsesThemeTokens(t *testing.T) {
	used := map[string]bool{}
	walkClientSource(t, func(rel, src string) {
		lines := findHueLiterals(src)
		if len(lines) == 0 {
			return
		}
		if _, ok := themeTokenAllowlist[rel]; ok {
			used[rel] = true
			return
		}
		for _, line := range lines {
			t.Errorf("client/src/%s:%d uses a literal colour or retired style; use the "+
				"tokens in client/src/styles/global.css (see CLAUDE.md \"Theme\")", rel, line)
		}
	})
	// A stale entry would silently exempt whatever lands in that file next.
	for rel := range themeTokenAllowlist {
		if !used[rel] {
			t.Errorf("client/src/%s is allowlisted in themeTokenAllowlist but holds no colour "+
				"literal any more; remove the entry", rel)
		}
	}
}

// legacyImport matches an import of the retired pre-redesign primitives, by
// alias or by relative path.
var legacyImport = regexp.MustCompile(`(?:from\s*|import\s*\(\s*|import\s+)['"][^'"]*components/legacy(?:/[^'"]*)?['"]`)

// TestClientHasNoLegacyImports keeps the pre-redesign primitives gone. The
// bridge directory existed only so pages could migrate one lane at a time.
func TestClientHasNoLegacyImports(t *testing.T) {
	legacyDir := filepath.Join(clientSrc, "components", "legacy")
	if _, err := os.Stat(legacyDir); err == nil {
		t.Errorf("%s exists again; the redesign removed the legacy bridge, build on components/ui and components/app", legacyDir)
	}
	walkClientSource(t, func(rel, src string) {
		for i, line := range strings.Split(stripComments(src), "\n") {
			if legacyImport.MatchString(line) {
				t.Errorf("client/src/%s:%d imports from components/legacy; use components/ui or components/app", rel, i+1)
			}
		}
	})
}

// TestHueLiteralDetection pins the colour-literal matcher with inline fixtures, so
// a broken regex cannot turn the guard above into a no-op.
func TestHueLiteralDetection(t *testing.T) {
	cases := []struct {
		src  string
		want bool
	}{
		{`className="bg-[#0ea5e9]"`, true},
		{`const c = '#a855f7'`, true},
		{`style={{ color: 'rgba(0,0,0,.4)' }}`, true},
		{`className="text-green-400"`, true},
		{`className="bg-success"`, false},
		{`className="text-macro-protein"`, false},
		{`stroke="var(--chart-2)"`, false},
		{`className="font-display"`, true},
		{`className="surface p-4"`, true},
		{`className="bg-white/50"`, true},
		{`className="border-macro-kcal/20"`, false},
		{`const cls = 'macro-stat--success'`, false},
		{`navigate('/settings#goals')`, false},
		{`<a href="#root">`, false},
		{`className="bg-foreground"`, false},
		{`className="text-destructive"`, false},
		{`className="bg-hatch"`, false},
		{`const surfaceArea = 1`, false},
		{`// a comment about a surface`, false},
	}
	for _, tc := range cases {
		got := len(findHueLiterals(tc.src)) > 0
		if got != tc.want {
			t.Errorf("findHueLiterals(%q) found=%v, want %v", tc.src, got, tc.want)
		}
	}
}

// TestLegacyImportDetection pins the legacy matcher.
func TestLegacyImportDetection(t *testing.T) {
	cases := []struct {
		src  string
		want bool
	}{
		{`import { Button } from '@/components/legacy/Button';`, true},
		{`import { Card } from "../../components/legacy/Card"`, true},
		{`const m = import('@/components/legacy/Sheet')`, true},
		{`import x from '@/components/legacy'`, true},
		{`import { Button } from '@/components/ui/button';`, false},
		{`// legacy QueryError from components/legacy/QueryError`, false},
	}
	for _, tc := range cases {
		got := false
		for _, line := range strings.Split(stripComments(tc.src), "\n") {
			got = got || legacyImport.MatchString(line)
		}
		if got != tc.want {
			t.Errorf("legacyImport on %q = %v, want %v", tc.src, got, tc.want)
		}
	}
}
