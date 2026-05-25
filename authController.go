package main

import (
	"chirpy/internal/auth"
	"chirpy/internal/database"
	"encoding/json"
	"net/http"
	"time"
)

func (cfg *apiConfig) loginHandler(w http.ResponseWriter, r *http.Request) {
	type params struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(r.Body)
	param := params{}
	err := decoder.Decode(&param)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	user, err := cfg.dbQueries.GetUserByEmail(r.Context(), param.Email)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}
	match, err := auth.CheckPasswordHash(param.Password, user.HashedPassword)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}
	if !match {
		w.Header().Set("Content-Type", "application/text")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("Incorrect email or password"))
		return
	}

	t, err := auth.MakeJWT(user.ID, cfg.jwtSecret, time.Duration(3600)*time.Second)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	refreshTok, err := cfg.dbQueries.CreateRefreshToken(r.Context(), database.CreateRefreshTokenParams{
		Token:     auth.MakeRefreshToken(),
		ExpiresAt: time.Now().Add(time.Hour * 24 * 60),
		UserID:    user.ID,
	})
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	resp := User{
		ID:           user.ID.String(),
		CreatedAt:    user.CreatedAt.Format(time.RFC3339Nano),
		UpdatedAt:    user.UpdatedAt.Format(time.RFC3339Nano),
		Email:        user.Email,
		Token:        t,
		RefreshToken: refreshTok.Token,
		IsChirpyRed:  user.IsChirpyRed,
	}
	dat, err := json.Marshal(&resp)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(dat)
}

func (cfg *apiConfig) refreshTokenHandler(w http.ResponseWriter, r *http.Request) {
	bearerToken, err := auth.GetBearerToken(r.Header)
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("missing authorization token"))
		return
	}

	tokenDb, err := cfg.dbQueries.GetRefreshToken(r.Context(), bearerToken)
	if err != nil || tokenDb.Token != bearerToken || tokenDb.ExpiresAt.Before(time.Now()) || tokenDb.RevokedAt.Valid {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid refresh token"))
		return
	}

	user, err := cfg.dbQueries.GetUserFromRefreshToken(r.Context(), bearerToken)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	t, err := auth.MakeJWT(user.ID, cfg.jwtSecret, time.Duration(3600)*time.Second)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	type response struct {
		Token string `json:"token"`
	}
	resp := response{
		Token: t,
	}
	dat, err := json.Marshal(&resp)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(dat)
}

func (cfg *apiConfig) revokeTokenHandler(w http.ResponseWriter, r *http.Request) {
	bearerToken, err := auth.GetBearerToken(r.Header)
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("missing authorization token"))
		return
	}

	err = cfg.dbQueries.RevokeRefreshToken(r.Context(), bearerToken)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(204)
	_, _ = w.Write([]byte("token revoked"))
}
