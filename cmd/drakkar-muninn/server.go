package main

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/sebdraven/mcp-drakkar/internal/muninn"
	"github.com/sebdraven/mcp-drakkar/internal/muninn/check"
	"github.com/sebdraven/mcp-drakkar/internal/muninn/ui"
)

// No route writes: the store is read-only, and so is the API.
func newHandler(store *muninn.Store) http.Handler {
	a := &api{store: store}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/sessions", a.sessions)
	mux.HandleFunc("GET /api/sessions/{id}/graph", a.graph)
	mux.HandleFunc("GET /api/sessions/{id}/export", a.export)
	mux.HandleFunc("GET /api/sessions/{id}/annotations", a.annotations)
	mux.HandleFunc("GET /api/sessions/{id}/check", a.checks)
	mux.HandleFunc("GET /api/observations/{id}", a.observation)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusMethodNotAllowed, "the Muninn API is read-only: GET only")
			return
		}
		writeError(w, http.StatusNotFound, "no such route")
	})
	static := http.FileServerFS(ui.FS)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusMethodNotAllowed, "GET only")
			return
		}
		static.ServeHTTP(w, r)
	})
	return guard(mux)
}

func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if !loopbackHost(r.Host) {
			writeError(w, http.StatusForbidden, "requests must name a loopback host")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type api struct{ store *muninn.Store }

func (a *api) sessions(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.Sessions(r.Context())
	respond(w, list, err)
}

func (a *api) graph(w http.ResponseWriter, r *http.Request) {
	g, err := a.store.Graph(r.Context(), r.PathValue("id"))
	respond(w, g, err)
}

func (a *api) export(w http.ResponseWriter, r *http.Request) {
	ex, err := a.store.Export(r.Context(), r.PathValue("id"), muninn.ExporterViewer)
	respond(w, ex, err)
}

func (a *api) annotations(w http.ResponseWriter, r *http.Request) {
	an, err := a.store.Annotations(r.Context(), r.PathValue("id"), muninn.ExporterViewer)
	respond(w, an, err)
}

// checks answers as trace_check does, with every violation.
func (a *api) checks(w http.ResponseWriter, r *http.Request) {
	rep, err := check.Session(r.Context(), a.store, r.PathValue("id"))
	respond(w, rep, err)
}

func (a *api) observation(w http.ResponseWriter, r *http.Request) {
	d, err := a.store.ObservationDetail(r.Context(), r.PathValue("id"))
	respond(w, d, err)
}

func respond(w http.ResponseWriter, v any, err error) {
	switch {
	case errors.Is(err, muninn.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
