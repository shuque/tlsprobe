package report

import (
	"encoding/json"
	"io"
)

type jsonlWriter struct {
	enc *json.Encoder
	err error
}

// NewJSONL returns a Writer that writes one JSON object per line.
func NewJSONL(w io.Writer) Writer {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &jsonlWriter{enc: enc}
}

func (j *jsonlWriter) Write(r AddressResult) error {
	if j.err != nil {
		return j.err
	}
	j.err = j.enc.Encode(r)
	return j.err
}

func (j *jsonlWriter) Close() error { return j.err }
