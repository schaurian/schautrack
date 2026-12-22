package handler

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/apierr"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// Link writes (parity contract, B3). They run the same service functions as
// the web's session handlers and fire the same broker events, so a link made
// in the app shows up in an open web tab and the other way round.
//
// Every write is about the caller's own side: a request the caller sends, a
// request sent TO the caller, the caller's label and what the caller shares.
// Nothing here can change what the other account shares.

// pathUserID reads the {user_id} path parameter.
func pathUserID(r *http.Request) (int, *apierr.Problem) {
	id, ok := model.ParseID(chi.URLParam(r, "user_id"))
	if !ok {
		return 0, apierr.BadRequest("The user_id must be a positive integer, from GET /api/v1/links.")
	}
	return id, nil
}

// linkProblem maps a service link error to its problem; nil for an
// unexpected error, which the caller logs as a 500.
func linkProblem(err error) *apierr.Problem {
	switch {
	case errors.Is(err, service.ErrNoSuchAccount):
		return apierr.New(http.StatusNotFound, "no-such-account", "No such account", "No account has that email.")
	case errors.Is(err, service.ErrSelfLink):
		p := apierr.New(http.StatusUnprocessableEntity, "self-link", "Self link", "An account cannot link to itself.")
		p.InvalidParams = []apierr.InvalidParam{{Name: "email", Reason: "must not be your own"}}
		return p
	case errors.Is(err, service.ErrAlreadyLinked):
		return apierr.New(http.StatusConflict, "already-linked", "Already linked",
			"The accounts are linked already, or a request between them is pending.")
	case errors.Is(err, service.ErrPartnerLinkLimit):
		return apierr.New(http.StatusConflict, "link-limit", "Link limit",
			fmt.Sprintf("The other account already has %d links.", MaxLinks))
	case errors.Is(err, service.ErrLinkLimit):
		return apierr.New(http.StatusConflict, "link-limit", "Link limit",
			fmt.Sprintf("You already have %d links.", MaxLinks))
	case errors.Is(err, service.ErrLinkNotFound):
		return apierr.NotFound("No such link or request.")
	}
	return nil
}

func (h *V1Handler) writeLinkErr(w http.ResponseWriter, r *http.Request, op string, err error) {
	if p := linkProblem(err); p != nil {
		apierr.Write(w, r, p)
		return
	}
	apierr.Write(w, r, dbFail(op, err))
}

// The broker calls, nil-guarded so the handlers run without a broker in tests.

func (h *V1Handler) linkChanged(toUserID int, kind string, detail map[string]any) {
	if h.Broker != nil {
		h.Broker.BroadcastLinkChange(toUserID, kind, detail)
	}
}

func (h *V1Handler) invalidateLinks(a, b int) {
	if h.Broker != nil {
		h.Broker.InvalidateLinks(a, b)
	}
}

// oneLinkV1 answers 200 with the caller's link to otherID.
func (h *V1Handler) oneLinkV1(w http.ResponseWriter, r *http.Request, otherID int) {
	links, err := h.linksV1(r.Context(), v1User(r).ID, otherID)
	if err != nil {
		apierr.Write(w, r, dbFail("read link", err))
		return
	}
	if len(links) != 1 {
		// Removed between the write and this read.
		apierr.Write(w, r, apierr.NotFound("No such link."))
		return
	}
	writeV1(w, http.StatusOK, links[0])
}

// CreateLinkRequestV1 handles POST /api/v1/link-requests.
func (h *V1Handler) CreateLinkRequestV1(w http.ResponseWriter, r *http.Request) {
	var in v1LinkRequestCreate
	if prob := decodeV1(w, r, &in); prob != nil {
		apierr.Write(w, r, prob)
		return
	}
	email := strings.TrimSpace(in.Email)
	if email == "" {
		apierr.Write(w, r, apierr.Unprocessable("An email is required.",
			apierr.InvalidParam{Name: "email", Reason: "must not be empty"}))
		return
	}

	user := v1User(r)
	sent, err := service.RequestLink(r.Context(), h.Pool, user.ID, email)
	if err != nil {
		h.writeLinkErr(w, r, "request link", err)
		return
	}

	// The same event the session handler sends, so the other account's open
	// web tab lists the request at once.
	h.linkChanged(sent.TargetID, "request", map[string]any{
		"requestId": sent.ID, "email": user.Email, "created_at": sent.CreatedAt,
	})

	// A request has no GET of its own; it is listed, with its id, by GET
	// /links. Location names that collection rather than a URL that 405s.
	w.Header().Set("Location", "/api/v1/links")
	writeV1(w, http.StatusCreated, v1LinkRequest{ID: sent.ID, Email: sent.TargetEmail, CreatedAt: sent.CreatedAt.UTC()})
}

// AcceptLinkRequestV1 handles POST /api/v1/link-requests/{id}/accept. Only
// the request's target may accept it; for the requester and anyone else the
// request does not exist (404).
func (h *V1Handler) AcceptLinkRequestV1(w http.ResponseWriter, r *http.Request) {
	id, prob := pathID(r)
	if prob != nil {
		apierr.Write(w, r, prob)
		return
	}

	user := v1User(r)
	requesterID, err := service.RespondLink(r.Context(), h.Pool, user.ID, id, true)
	if err != nil {
		h.writeLinkErr(w, r, "accept link request", err)
		return
	}

	// Both accounts' accepted-links sets changed: drop the broker's cached
	// targets so activity starts crossing the new link at once.
	h.invalidateLinks(user.ID, requesterID)
	h.linkChanged(requesterID, "accepted", map[string]any{
		"linkId": id, "userId": user.ID, "email": user.Email,
	})
	h.oneLinkV1(w, r, requesterID)
}

// DeleteLinkRequestV1 handles DELETE /api/v1/link-requests/{id}: the target
// declines, the requester cancels. Only a PENDING request: the id space is
// shared with accepted links, which DELETE /links/{user_id} removes.
func (h *V1Handler) DeleteLinkRequestV1(w http.ResponseWriter, r *http.Request) {
	id, prob := pathID(r)
	if prob != nil {
		apierr.Write(w, r, prob)
		return
	}

	user := v1User(r)
	removed, err := service.RemoveLink(r.Context(), h.Pool, user.ID, id, service.LinkPending)
	if err != nil {
		h.writeLinkErr(w, r, "delete link request", err)
		return
	}

	h.invalidateLinks(user.ID, removed.OtherID(user.ID))
	if removed.TargetID == user.ID {
		h.linkChanged(removed.RequesterID, "declined", map[string]any{"requestId": id, "email": user.Email})
	} else {
		h.linkChanged(removed.TargetID, "cancelled", map[string]any{"requestId": id})
	}
	noContent(w)
}

// UpdateLinkV1 handles PATCH /api/v1/links/{user_id}: the caller's label for
// the link and what the caller shares with that account. An absent field, or
// an absent share category, is left alone.
func (h *V1Handler) UpdateLinkV1(w http.ResponseWriter, r *http.Request) {
	otherID, prob := pathUserID(r)
	if prob != nil {
		apierr.Write(w, r, prob)
		return
	}
	var in v1LinkPatch
	if prob := decodeV1(w, r, &in); prob != nil {
		apierr.Write(w, r, prob)
		return
	}

	var label *string
	if in.Label.Set && in.Label.Value != nil {
		trimmed := strings.TrimSpace(*in.Label.Value)
		if utf8.RuneCountInString(trimmed) > linkLabelMax {
			apierr.Write(w, r, apierr.Unprocessable("The label is too long.",
				apierr.InvalidParam{Name: "label", Reason: fmt.Sprintf("at most %d characters", linkLabelMax)}))
			return
		}
		// An empty label clears it, as on the web.
		if trimmed != "" {
			label = &trimmed
		}
	}

	user := v1User(r)
	linkID, err := service.AcceptedLinkID(r.Context(), h.Pool, user.ID, otherID)
	if err != nil {
		h.writeLinkErr(w, r, "find link", err)
		return
	}

	if in.Label.Set {
		if _, err := service.SetLinkLabel(r.Context(), h.Pool, user.ID, linkID, label); err != nil {
			h.writeLinkErr(w, r, "set link label", err)
			return
		}
		if h.Broker != nil {
			sent := ""
			if label != nil {
				sent = *label
			}
			h.Broker.BroadcastLinkLabelChange(linkID, user.ID, sent)
		}
	}

	if s := in.SharesToThem; s != nil {
		patch := map[string]bool{}
		for key, v := range map[string]*bool{
			service.ShareNutrition: s.Nutrition, service.ShareWeight: s.Weight,
			service.ShareTodos: s.Todos, service.ShareNotes: s.Notes, service.ShareSavedFoods: s.SavedFoods,
		} {
			if v != nil {
				patch[key] = *v
			}
		}
		if len(patch) > 0 {
			saved, _, err := service.SetLinkShares(r.Context(), h.Pool, user.ID, linkID, patch, true)
			if err != nil {
				h.writeLinkErr(w, r, "set link shares", err)
				return
			}
			// As the session handler: drop the cached shares so a revoked
			// category stops at once, and tell both sides.
			h.invalidateLinks(user.ID, otherID)
			if h.Broker != nil {
				h.Broker.BroadcastLinkSharesChange(linkID, user.ID, saved)
				h.Broker.BroadcastLinkSharesChange(linkID, otherID, saved)
			}
		}
	}

	h.oneLinkV1(w, r, otherID)
}

// DeleteLinkV1 handles DELETE /api/v1/links/{user_id}: unlink. Only an
// ACCEPTED link; a pending request is DELETE /link-requests/{id}.
func (h *V1Handler) DeleteLinkV1(w http.ResponseWriter, r *http.Request) {
	otherID, prob := pathUserID(r)
	if prob != nil {
		apierr.Write(w, r, prob)
		return
	}

	user := v1User(r)
	linkID, err := service.AcceptedLinkID(r.Context(), h.Pool, user.ID, otherID)
	if err != nil {
		h.writeLinkErr(w, r, "find link", err)
		return
	}
	if _, err := service.RemoveLink(r.Context(), h.Pool, user.ID, linkID, service.LinkAccepted); err != nil {
		h.writeLinkErr(w, r, "remove link", err)
		return
	}

	h.invalidateLinks(user.ID, otherID)
	h.linkChanged(otherID, "removed", map[string]any{"linkId": linkID})
	noContent(w)
}
