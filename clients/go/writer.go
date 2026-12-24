package oluso

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
)

// recorder is a ResponseWriter that notes the status and takes the outcome header out before the headers leave.
type recorder struct {
	http.ResponseWriter
	header  string
	status  int // the final status, or 0 while nothing is written
	outcome string
}

// wrap returns a ResponseWriter with the optional interfaces w has, and the recorder behind it.
func wrap(w http.ResponseWriter, header string) (http.ResponseWriter, *recorder) {
	rec := &recorder{ResponseWriter: w, header: header}
	_, flushes := w.(http.Flusher)
	_, hijacks := w.(http.Hijacker)
	_, pushes := w.(http.Pusher)
	switch {
	case flushes && hijacks:
		return http1Writer{rec}, rec
	case flushes && pushes:
		return http2Writer{rec}, rec
	case flushes:
		return flushWriter{rec}, rec
	}
	return rec, rec
}

func (r *recorder) takeOutcome() {
	h := r.Header()
	if values, there := h[r.header]; there {
		if len(values) > 0 {
			r.outcome = strings.ToLower(strings.TrimSpace(values[len(values)-1]))
		}
		delete(h, r.header)
	}
}

func (r *recorder) WriteHeader(status int) {
	r.takeOutcome()
	if r.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

// start is what a write without WriteHeader does: send the headers with a 200.
func (r *recorder) start() {
	if r.status == 0 {
		r.takeOutcome()
		r.status = http.StatusOK
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.start()
	return r.ResponseWriter.Write(b)
}

func (r *recorder) WriteString(s string) (int, error) {
	r.start()
	return io.WriteString(r.ResponseWriter, s)
}

// ReadFrom keeps the server's own fast path for files.
func (r *recorder) ReadFrom(src io.Reader) (int64, error) {
	r.start()
	return io.Copy(r.ResponseWriter, src)
}

// FlushError serves http.ResponseController, which would otherwise flush the server's writer directly and send the
// outcome header with it.
func (r *recorder) FlushError() error {
	r.takeOutcome()
	err := http.NewResponseController(r.ResponseWriter).Flush()
	if r.status == 0 && !errors.Is(err, http.ErrNotSupported) {
		r.status = http.StatusOK
	}
	return err
}

// Unwrap gives http.ResponseController the server's writer, for deadlines and full duplex.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *recorder) hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := r.ResponseWriter.(http.Hijacker).Hijack()
	if err == nil && r.status == 0 {
		r.status = http.StatusSwitchingProtocols
	}
	return conn, rw, err
}

type flushWriter struct{ *recorder }

func (w flushWriter) Flush() { w.FlushError() }

type http1Writer struct{ *recorder }

func (w http1Writer) Flush()                                       { w.FlushError() }
func (w http1Writer) Hijack() (net.Conn, *bufio.ReadWriter, error) { return w.hijack() }

type http2Writer struct{ *recorder }

func (w http2Writer) Flush() { w.FlushError() }
func (w http2Writer) Push(target string, opts *http.PushOptions) error {
	return w.ResponseWriter.(http.Pusher).Push(target, opts)
}
