package handler

import (
	"fmt"
	"net/http"
	"testing"

	"schautrack/internal/service"
)

// A linked account's macros: only the ones it tracks are shared, as on the
// web's dashboard ("Not shared" for the rest). The app mirrored the web from
// v1 data that carried every macro, so it showed grams the web withholds
// (app parity review round 2, finding 3).

// seedFriendTrackingProteinOnly links a friend who shares everything with the
// caller and tracks calories and protein only, and gives them one entry that
// carries carbs and fat as well (logged while those were still tracked).
func seedFriendTrackingProteinOnly(e *v1Env) (friendID, entryID int) {
	e.t.Helper()
	friendID, _ = e.seedUser("-macros")
	e.link(friendID, e.UserID, allShares(), noShares())
	if _, err := e.Pool.Exec(e.Ctx,
		`UPDATE users SET macros_enabled = '{"calories":true,"protein":true,"carbs":false}' WHERE id = $1`, friendID); err != nil {
		e.t.Fatalf("setting the friend's macros: %v", err)
	}
	if err := e.Pool.QueryRow(e.Ctx, `
		INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g, carbs_g, fat_g)
		VALUES ($1, '2026-08-05', 640, 'Friend lunch', 30, 70, 20) RETURNING id`, friendID).Scan(&entryID); err != nil {
		e.t.Fatalf("seeding the friend's entry: %v", err)
	}
	return friendID, entryID
}

func TestV1FriendEntriesCarryOnlyTheMacrosTheyTrack(t *testing.T) {
	e := newV1Env(t)
	friendID, entryID := seedFriendTrackingProteinOnly(e)
	token := e.token(service.ScopeEntriesRead, service.ScopeLinksRead)

	check := func(where string, en v1Entry) {
		t.Helper()
		if en.Macros.ProteinG == nil || *en.Macros.ProteinG != 30 {
			t.Errorf("%s: protein (tracked) = %v, want 30", where, en.Macros.ProteinG)
		}
		if en.Macros.CarbsG != nil || en.Macros.FatG != nil {
			t.Errorf("%s: carbs/fat are not tracked by the friend and must be null, got carbs=%v fat=%v",
				where, en.Macros.CarbsG, en.Macros.FatG)
		}
	}

	list := e.get(fmt.Sprintf("/api/v1/entries?user=%d", friendID), token)
	if list.Code != http.StatusOK {
		t.Fatalf("list: status = %d (body: %s)", list.Code, list.Body.String())
	}
	requireSchema(t, list, "EntryList")
	var page v1List[v1Entry]
	decodeJSON(t, list, &page)
	if len(page.Data) != 1 || page.Data[0].ID != entryID {
		t.Fatalf("list: want the friend's one entry %d, got %s", entryID, list.Body.String())
	}
	check("GET /entries?user=", page.Data[0])

	one := e.get(fmt.Sprintf("/api/v1/entries/%d?user=%d", entryID, friendID), token)
	if one.Code != http.StatusOK {
		t.Fatalf("get: status = %d (body: %s)", one.Code, one.Body.String())
	}
	var en v1Entry
	decodeJSON(t, one, &en)
	check("GET /entries/{id}?user=", en)
}

func TestV1OwnEntriesKeepEveryMacro(t *testing.T) {
	e := newV1Env(t)
	// The caller tracks no macros at all, yet their own data is theirs to read in full.
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macros_enabled = '{"calories":true}' WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Pool.Exec(e.Ctx, `
		INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g, carbs_g, fat_g)
		VALUES ($1, '2026-08-05', 500, 'Mine', 10, 60, 15)`, e.UserID); err != nil {
		t.Fatal(err)
	}
	rec := e.get("/api/v1/entries", e.token(service.ScopeEntriesRead))
	var page v1List[v1Entry]
	decodeJSON(t, rec, &page)
	if len(page.Data) != 1 || page.Data[0].Macros.CarbsG == nil || *page.Data[0].Macros.CarbsG != 60 {
		t.Fatalf("own entry lost a macro: %s", rec.Body.String())
	}
}

func TestV1LinksSayWhichMacrosTheFriendTracks(t *testing.T) {
	e := newV1Env(t)
	friendID, _ := seedFriendTrackingProteinOnly(e)

	rec := e.get("/api/v1/links", e.token(service.ScopeLinksRead))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "LinkList")
	var out v1LinkList
	decodeJSON(t, rec, &out)
	if len(out.Data) != 1 || out.Data[0].UserID != friendID {
		t.Fatalf("want the one link to %d, got %s", friendID, rec.Body.String())
	}
	want := map[string]bool{"protein": true, "carbs": false, "fat": false, "fiber": false, "sugar": false}
	got := out.Data[0].MacrosEnabled
	if len(got) != len(want) {
		t.Fatalf("macros_enabled = %v, want every macro key: %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("macros_enabled[%s] = %v, want %v (all: %v)", k, got[k], v, got)
		}
	}
}
