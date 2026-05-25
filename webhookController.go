package main

import (
	"chirpy/internal/auth"
	"encoding/json"
	"net/http"

	"github.com/google/uuid"
)

func (cfg *apiConfig) postWebhookHandler(w http.ResponseWriter, r *http.Request) {
	type params struct {
		Event string `json:"event"`
		Data  struct {
			UserId string `json:"user_id"`
		} `json:"data"`
	}

	key, err := auth.GetAPIKey(r.Header)
	if err != nil || key != cfg.polkaKey {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	decoder := json.NewDecoder(r.Body)
	param := params{}
	err = decoder.Decode(&param)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	if param.Event != "user.upgraded" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(204)
		return
	}
	_, err = cfg.dbQueries.SetChirpyRed(r.Context(), uuid.MustParse(param.Data.UserId))
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(204)
}
