package ipintel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

type resultKey struct{}

func ResultFromContext(ctx context.Context) (ScoreResult, bool) {
	v, ok := ctx.Value(resultKey{}).(ScoreResult)
	return v, ok
}

type Middleware struct {
	Extractor Extractor
	Scorer    *Scorer
	OnError   func(http.ResponseWriter, *http.Request, error)
}

func (m Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, e := m.Extractor.ClientIP(r)
		if e == nil {
			if m.Scorer.Behavior != nil {
				e = m.Scorer.Behavior.Observe(r.Context(), ip)
			}
			if e == nil {
				var result ScoreResult
				result, e = m.Scorer.Evaluate(r.Context(), ip)
				if e == nil {
					r = r.WithContext(context.WithValue(r.Context(), resultKey{}, result))
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		if m.OnError != nil {
			m.OnError(w, r, e)
			return
		}
		http.Error(w, "IP intelligence unavailable", http.StatusServiceUnavailable)
	})
}

// API exposes scoring and CAPTCHA result recording as JSON HTTP endpoints.
type API struct {
	Scorer    *Scorer
	Extractor Extractor
}
type resultRequest struct {
	IP     string `json:"ip"`
	Solved bool   `json:"solved"`
}
type apiError struct {
	Error string `json:"error"`
}

// ServeHTTP routes POST /v1/score, POST /v1/result and GET /healthz.
func (a API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/healthz" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case r.URL.Path == "/v1/score" && r.Method == http.MethodPost:
		a.score(w, r)
	case r.URL.Path == "/v1/result" && r.Method == http.MethodPost:
		a.record(w, r)
	default:
		writeJSON(w, http.StatusNotFound, apiError{Error: "not found"})
	}
}
func (a API) score(w http.ResponseWriter, r *http.Request) {
	// Derive IP from the connection and trusted proxy headers; never trust a JSON-supplied IP.
	ip, err := a.Extractor.ClientIP(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid or unavailable client IP"})
		return
	}
	if a.Scorer == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "scoring unavailable"})
		return
	}
	if a.Scorer.Behavior != nil {
		if err = a.Scorer.Behavior.Observe(r.Context(), ip); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "behavior store unavailable"})
			return
		}
	}
	result, err := a.Scorer.Evaluate(r.Context(), ip)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "scoring unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, result)
}
func (a API) record(w http.ResponseWriter, r *http.Request) {
	var req resultRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid JSON request"})
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid ip"})
		return
	}
	if a.Scorer == nil || a.Scorer.Behavior == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "behavior store unavailable"})
		return
	}
	if err = a.Scorer.Behavior.RecordResult(r.Context(), ip.String(), req.Solved); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "could not record result"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "recorded"})
}
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func decodeJSON(r *http.Request, dst interface{}) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra interface{}
	if err := dec.Decode(&extra); err == nil {
		return fmt.Errorf("multiple JSON values")
	}
	return nil
}
