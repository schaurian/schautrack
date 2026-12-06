package handler

import (
	"errors"
	"fmt"
	"net/http"

	"schautrack/internal/apierr"
)

// SaveEntryAsFoodV1 handles POST /api/v1/entries/{id}/save-as-food: a saved
// food made from one of the caller's own entries, through the same
// saveEntryAsFood the web's entry menu uses.
//
// The route needs foods:write AND entries:read, since it reads an entry. The
// entry is looked up by id and owner, so another account's entry answers 404,
// exactly like one that does not exist — a 403 would confirm the id is real.
// It takes no body. It is wrapped in withIdempotency: a retried request
// replays the first 201 instead of tripping over the name it just took.
func (h *V1Handler) SaveEntryAsFoodV1(w http.ResponseWriter, r *http.Request) {
	id, prob := pathID(r)
	if prob != nil {
		apierr.Write(w, r, prob)
		return
	}

	user := v1User(r)
	f, err := saveEntryAsFood(r.Context(), h.Pool, user.ID, id, nil)
	switch {
	case errors.Is(err, errSaveEntryNotFound):
		apierr.Write(w, r, apierr.NotFound("No entry with that id exists on this account."))
		return
	case errors.Is(err, errSaveEntryNoName):
		apierr.Write(w, r, apierr.Conflict("The entry has no name, so it cannot become a saved food. Give it one first."))
		return
	case errors.Is(err, errSavedFoodLimit):
		apierr.Write(w, r, apierr.Conflict(
			fmt.Sprintf("You already have the maximum of %d saved foods.", MaxSavedFoods)))
		return
	case errors.Is(err, errSavedFoodExists):
		apierr.Write(w, r, apierr.Conflict("A saved food with that name already exists."))
		return
	case err != nil:
		apierr.Write(w, r, dbFail("save entry as food", err))
		return
	}

	h.broadcastFoods(user.ID)
	w.Header().Set("Location", fmt.Sprintf("/api/v1/saved-foods/%d", f.ID))
	writeV1(w, http.StatusCreated, f)
}
