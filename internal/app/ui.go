package app

import (
	"net/http"
	"os"
)

// ui serves the embedded/configured management console.
// The full implementation is intentionally kept small for the public build.
type ui struct {
	file string
}

func newUI(file string) *ui { return &ui{file: file} }

func (u *ui) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; object-src 'none'; connect-src 'self'")
		data, err := os.ReadFile(u.file)
		if err != nil {
			http.Error(w, "ui unavailable", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})
}
