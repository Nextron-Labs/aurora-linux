package thorv3

import (
	"bytes"
	"encoding/json"
	"os"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// testdata/thor-event.json is THOR's JSON schema for log events, generated
// from github.com/NextronSystems/jsonlog at the commit pinned in go.mod:
//
//	cd thorlog/jsonschema && go run . log > thor-event.json
//
// Every event the tests below produce is validated against it. The library's
// own parser is more lenient than the schema (it accepts a null where the
// schema wants an object), and strict consumers of Nextron's logs use the schema.
var (
	schemaOnce sync.Once
	schema     *jsonschema.Schema
	schemaErr  error
)

func loadSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		data, err := os.ReadFile("testdata/thor-event.json")
		if err != nil {
			schemaErr = err
			return
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			schemaErr = err
			return
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource("thor-event.json", doc); err != nil {
			schemaErr = err
			return
		}
		schema, schemaErr = c.Compile("thor-event.json")
	})
	return schema, schemaErr
}

// validateAgainstSchema fails the test when line is not a valid THOR event.
func validateAgainstSchema(t *testing.T, line []byte) {
	t.Helper()
	s, err := loadSchema()
	if err != nil {
		t.Fatalf("loading the THOR schema: %v", err)
	}
	var doc any
	if err := json.Unmarshal(line, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if err := s.Validate(doc); err != nil {
		t.Fatalf("event violates the THOR schema: %v\n%s", err, line)
	}
}

// TestSchemaRejectsBrokenEvents guards the guard: a validator that accepts
// everything would make every other check worthless.
func TestSchemaRejectsBrokenEvents(t *testing.T) {
	s, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	good := `{"type":"THOR message","meta":{"time":"2026-12-02T10:00:00Z","level":"Info","module":"Aurora","scan_id":"S-x","event_id":"","hostname":"h"},"message":"m","fields":{},"log_version":"v3.0.0"}`
	var doc map[string]any
	_ = json.Unmarshal([]byte(good), &doc)
	if err := s.Validate(doc); err != nil {
		t.Fatalf("the reference event must be valid: %v", err)
	}
	delete(doc["meta"].(map[string]any), "scan_id")
	if s.Validate(doc) == nil {
		t.Fatal("an event without meta.scan_id must be rejected")
	}
}

// TestSparseEventsAreSchemaValid: a short-lived process leaves events with
// almost no fields. Each event source must still produce a valid event.
func TestSparseEventsAreSchemaValid(t *testing.T) {
	for _, id := range []uint16{0, 1, 3, 11, 100, 200, 300} {
		for _, fields := range []map[string]string{
			nil,
			{},
			{"ProcessId": "4"},
			{"ProcessId": "4", "TargetFilename": "/x"},
			{"Image": "", "CommandLine": "", "ProcessId": "-3", "Initiated": "true"},
			{"Image": "/bin/\xff\xfe", "CommandLine": "a\x00b"},
		} {
			f := &Formatter{Hostname: "h", ScanID: "S-abcdefghijkl"}
			line, err := f.Format(newEntry(sigmaPayload(id, fields, Match{Field: "ProcessId", Value: "4"}), 0, "x"))
			if err != nil {
				t.Fatalf("event %d %v: %v", id, fields, err)
			}
			validateAgainstSchema(t, line)
		}
	}
}
