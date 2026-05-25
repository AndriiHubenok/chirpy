package main

import (
	"chirpy/internal/auth"
	"chirpy/internal/database"
	"encoding/json"
	"net/http"
	"time"
)

func (cfg *apiConfig) postUserHandler(w http.ResponseWriter, r *http.Request) {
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

	hashPass, err := auth.HashPassword(param.Password)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}
	user, err := cfg.dbQueries.CreateUser(r.Context(), database.CreateUserParams{
		Email:          param.Email,
		HashedPassword: hashPass,
	})
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	respUser := User{
		ID:          user.ID.String(),
		CreatedAt:   user.CreatedAt.Format(time.RFC3339Nano),
		UpdatedAt:   user.UpdatedAt.Format(time.RFC3339Nano),
		Email:       user.Email,
		IsChirpyRed: user.IsChirpyRed,
	}

	dat, err := json.Marshal(&respUser)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(dat)
}

func (cfg *apiConfig) putUserHandler(w http.ResponseWriter, r *http.Request) {
	type params struct {
		Email    string `json:"email"`
		Password string `json:"password"`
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

	hashPass, err := auth.HashPassword(param.Password)
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}

	user, err := cfg.dbQueries.UpdateUser(r.Context(), database.UpdateUserParams{
		Email:          param.Email,
		HashedPassword: hashPass,
		ID:             uuidUser,
	})
	if err != nil {
		errorR := errorResponse{}
		errorR.Error = err.Error()
		responseWithError(errorR, w)
		return
	}
	respUser := User{
		ID:          user.ID.String(),
		CreatedAt:   user.CreatedAt.Format(time.RFC3339Nano),
		UpdatedAt:   user.UpdatedAt.Format(time.RFC3339Nano),
		Email:       user.Email,
		IsChirpyRed: user.IsChirpyRed,
	}
	dat, err := json.Marshal(&respUser)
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
