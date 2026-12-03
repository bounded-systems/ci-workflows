package main

import (
	"net/http"

	"example.com/fixture/internal/runner"
)

// PLANTED ISSUE (do not fix): the `cmd` query parameter reaches exec.Command in
// internal/runner through runner.Run, across two packages.
func main() {
	http.HandleFunc("/run", func(w http.ResponseWriter, r *http.Request) {
		out, _ := runner.Run(r.URL.Query().Get("cmd"))
		w.Write(out)
	})
	http.ListenAndServe(":8080", nil)
}
