package main

import (
	"io"
	"net/http"
	"os"
)

func main() {
	buf := make([]byte, 256*1024)
	http.HandleFunc("/generate_204", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	http.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "17179869184")
		for {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	})
	http.HandleFunc("/up", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		w.Write([]byte(string(rune('0' + n%10))))
	})
	http.ListenAndServe(os.Args[1], nil)
}
