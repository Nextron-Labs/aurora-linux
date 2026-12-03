package logging

// ThorPayloadField is the log field that carries the alert data for the THOR
// v3 formatter (lib/thorv3). Every other formatter leaves it out; no other
// field is touched.
const ThorPayloadField = "_thor"

func isInternalField(name string) bool { return name == ThorPayloadField }
