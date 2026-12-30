package handler

import (
	"regexp"
	"slices"
	"testing"

	"schautrack/internal/service"
)

// The web and the app keep a copy of the default Today order for a payload
// without today_sections (an older server, a stale cache). Each copy must be
// the server's table. The app's own unit test pins its copy too, because
// app-only changes do not run this package.
func TestClientTodaySectionDefaultsMatchServer(t *testing.T) {
	want := service.DefaultTodaySections

	// client/src/pages/Dashboard/todaySections.ts:
	// export const DEFAULT_TODAY_SECTIONS: readonly TodaySectionId[] = ['nutrition', ...];
	ts := readRepoFile(t, "client", "src", "pages", "Dashboard", "todaySections.ts")
	m := regexp.MustCompile(`export const DEFAULT_TODAY_SECTIONS[^=]*=\s*\[([^\]]*)\]`).FindSubmatch(ts)
	if m == nil {
		t.Fatal("todaySections.ts: no `export const DEFAULT_TODAY_SECTIONS = [ ... ]` found")
	}
	var got []string
	for _, v := range regexp.MustCompile(`'(\w+)'`).FindAllSubmatch(m[1], -1) {
		got = append(got, string(v[1]))
	}
	if !slices.Equal(got, want) {
		t.Errorf("client DEFAULT_TODAY_SECTIONS = %v, server default is %v", got, want)
	}

	// The TS id union lists every known id too.
	u := regexp.MustCompile(`export type TodaySectionId\s*=\s*([^;]*);`).FindSubmatch(ts)
	if u == nil {
		t.Fatal("todaySections.ts: no `export type TodaySectionId = ...;` found")
	}
	var union []string
	for _, v := range regexp.MustCompile(`'(\w+)'`).FindAllSubmatch(u[1], -1) {
		union = append(union, string(v[1]))
	}
	slices.Sort(union)
	sorted := slices.Clone(want)
	slices.Sort(sorted)
	if !slices.Equal(union, sorted) {
		t.Errorf("client TodaySectionId = %v, server ids are %v", union, sorted)
	}

	// app/shared/.../ui/today/TodayLogic.kt: enum class TodaySection(val id: String) { Nutrition("nutrition"), ... }
	// and val DEFAULT_TODAY_SECTIONS = listOf(TodaySection.Nutrition, ...).
	kt := readRepoFile(t, "app", "shared", "src", "commonMain", "kotlin", "to", "schauer", "schautrack", "ui", "today", "TodayLogic.kt")
	e := regexp.MustCompile(`(?s)enum class TodaySection\(val id: String\)\s*\{(.*?)\}`).FindSubmatch(kt)
	if e == nil {
		t.Fatal("TodayLogic.kt: no `enum class TodaySection(val id: String) { ... }` found")
	}
	idOf := map[string]string{}
	for _, v := range regexp.MustCompile(`(\w+)\("(\w+)"\)`).FindAllSubmatch(e[1], -1) {
		idOf[string(v[1])] = string(v[2])
	}
	l := regexp.MustCompile(`(?s)val DEFAULT_TODAY_SECTIONS: List<TodaySection> = listOf\((.*?)\)`).FindSubmatch(kt)
	if l == nil {
		t.Fatal("TodayLogic.kt: no `val DEFAULT_TODAY_SECTIONS: List<TodaySection> = listOf(...)` found")
	}
	var gotKt []string
	for _, v := range regexp.MustCompile(`TodaySection\.(\w+)`).FindAllSubmatch(l[1], -1) {
		gotKt = append(gotKt, idOf[string(v[1])])
	}
	if !slices.Equal(gotKt, want) {
		t.Errorf("app DEFAULT_TODAY_SECTIONS = %v, server default is %v", gotKt, want)
	}
	if len(idOf) != len(want) {
		t.Errorf("app TodaySection has %d ids (%v), server has %d", len(idOf), idOf, len(want))
	}
}
