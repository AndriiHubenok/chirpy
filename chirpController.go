package main

import (
	"chirpy/internal/auth"
	"chirpy/internal/database"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (cfg *apiConfig) postChirpHandler(w http.ResponseWriter, r *http.Request) {
	forbiddenWords := [3]string{"kerfuffle", "sharbert", "fornax"}
	type params struct {
		Body string `json:"body"`
	}

	bearerToken, err := auth.GetBearerToken(r.Header)
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("missing authorization token"))
		return
	}

	uuidUser, err := auth.ValidateJWT(bearerToken, cfg.jwtSecret)
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid token"))
		return
	}

	decoder := json.NewDecoder(r.Body)
	param := params{}
	if err := decoder.Decode(&param); err != nil {
		errorR := errorResponse{Error: err.Error()}
		responseWithError(errorR, w)
		return
	}

	if len(param.Body) > 140 {
		errorR := errorResponse{Error: "Chirp is too long"}
		responseWithError(errorR, w)
		return
	}

	words := strings.Fields(param.Body)
	newBody := ""
	for _, word := range words {
		isValid := true
		for _, forbidden := range forbiddenWords {
			if strings.EqualFold(strings.ToLower(word), forbidden) {
				newBody += "**** "
				isValid = false
				break
			}
		}
		if isValid {
			newBody += word + " "
		}
	}
	newBody = strings.TrimSpace(newBody)

	ch, err := cfg.dbQueries.CreateChirp(r.Context(), database.CreateChirpParams{
		Body:   newBody,
		UserID: uuidUser,
	})
	if err != nil {
		errorR := errorResponse{Error: err.Error()}
		responseWithError(errorR, w)
		return
	}

	resp := Chirp{
		ID:        ch.ID.String(),
		CreatedAt: ch.CreatedAt.Format(time.RFC3339Nano),
		UpdatedAt: ch.UpdatedAt.Format(time.RFC3339Nano),
		Body:      ch.Body,
		UserID:    ch.UserID.String(),
	}
	dat, err := json.Marshal(&resp)
	if err != nil {
		errorR := errorResponse{Error: err.Error()}
		responseWithError(errorR, w)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(dat)
}

func (cfg *apiConfig) getChirpsHandler(w http.ResponseWriter, r *http.Request) {
	authorID := r.URL.Query().Get("author_id")
	sortType := r.URL.Query().Get("sort")

	var chirps []database.Chirp
	var err error

	if authorID != "" {
		userID, err := uuid.Parse(authorID)
		if err != nil {
			errorR := errorResponse{Error: "Invalid author_id"}
			responseWithError(errorR, w)
			return
		}
		chirps, err = cfg.dbQueries.GetChirpsByUserIDOrderByCreatedAt(r.Context(), userID)
	} else {
		chirps, err = cfg.dbQueries.GetChirpsOrderByCreatedAt(r.Context())
	}

	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	if sortType == "desc" {
		sort.Slice(chirps, func(i, j int) bool { return chirps[i].CreatedAt.After(chirps[j].CreatedAt) })
	}

	resp := make([]Chirp, 0, len(chirps))
	for _, c := range chirps {
		resp = append(resp, Chirp{
			ID:        c.ID.String(),
			CreatedAt: c.CreatedAt.Format(time.RFC3339Nano),
			UpdatedAt: c.UpdatedAt.Format(time.RFC3339Nano),
			Body:      c.Body,
			UserID:    c.UserID.String(),
		})
	}

	dat, err := json.Marshal(resp)
	if err != nil {
		errorR := errorResponse{Error: err.Error()}
		responseWithError(errorR, w)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(dat)
}

func (cfg *apiConfig) getChirpByIdHandler(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/chirps/")
	id, err := uuid.Parse(idStr)
	if err != nil {
		errorR := errorResponse{Error: "Invalid chirp ID"}
		responseWithError(errorR, w)
		return
	}

	chirp, err := cfg.dbQueries.GetChirp(r.Context(), id)
	if err != nil {
		errorR := errorResponse{Error: err.Error()}
		responseWithError(errorR, w)
		return
	}

	if chirp.ID == uuid.Nil {
		errorR := errorResponse{Error: "Chirp not found"}
		responseWithError(errorR, w)
		return
	}

	ch := Chirp{
		ID:        chirp.ID.String(),
		CreatedAt: chirp.CreatedAt.Format(time.RFC3339Nano),
		UpdatedAt: chirp.UpdatedAt.Format(time.RFC3339Nano),
		Body:      chirp.Body,
		UserID:    chirp.UserID.String(),
	}

	dat, err := json.Marshal(&ch)
	if err != nil {
		errorR := errorResponse{Error: err.Error()}
		responseWithError(errorR, w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(dat)
}

func (cfg *apiConfig) deleteChirpHandler(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/chirps/")

	bearerToken, err := auth.GetBearerToken(r.Header)
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("missing authorization token"))
		return
	}

	uuidUser, err := auth.ValidateJWT(bearerToken, cfg.jwtSecret)
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid token"))
		return
	}

	id, err := uuid.Parse(idStr)
	if err != nil {
		errorR := errorResponse{Error: "Invalid chirp ID"}
		responseWithError(errorR, w)
		return
	}

	chirp, err := cfg.dbQueries.GetChirp(r.Context(), id)
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("chirp not found"))
		return
	}

	if chirp.UserID != uuidUser {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("chirp id mismatch"))
		return
	}

	err = cfg.dbQueries.DeleteChirp(r.Context(), id)
	if err != nil {
		errorR := errorResponse{Error: err.Error()}
		responseWithError(errorR, w)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNoContent)
	_, _ = w.Write([]byte("chirp deleted"))
}
