package diagnose

import "testing"

// TestConnectionFailuresWithIPv6Addresses reads the address and port of failed connections the way clients print
// them in an IPv6 or dual-stack cluster: Go brackets the address, Node does not (ECONNREFUSED ::1:6379, which a Node
// app prints when localhost resolves to ::1).
func TestConnectionFailuresWithIPv6Addresses(t *testing.T) {
	for _, c := range []struct {
		line, host string
		port       int32
		how        string
	}{
		{"Error: connect ECONNREFUSED ::1:6379", "::1", 6379, "refused"},
		{"Error: connect ECONNREFUSED 127.0.0.1:6379", "127.0.0.1", 6379, "refused"},
		{"dial tcp [::1]:5432: connect: connection refused", "::1", 5432, "refused"},
		{"dial tcp [fd00:10:96::a]:443: connect: no route to host", "fd00:10:96::a", 443, "unreachable"},
		{"dial tcp 10.96.0.10:443: connect: no route to host", "10.96.0.10", 443, "unreachable"},
		{"dial tcp [fd00:10:96::a]:443: i/o timeout", "fd00:10:96::a", 443, "timed out"},
		{"dial tcp 10.96.0.10:443: i/o timeout", "10.96.0.10", 443, "timed out"},
		{"Error: connect ETIMEDOUT 2001:db8::7:5432", "2001:db8::7", 5432, "timed out"},
		{"Error: connect ETIMEDOUT 203.0.113.7:5432", "203.0.113.7", 5432, "timed out"},
	} {
		host, port, how, _ := connectFailure([]string{c.line})
		if host != c.host || port != c.port || how != c.how {
			t.Errorf("%q: %s %d %s; want %s %d %s", c.line, host, port, how, c.host, c.port, c.how)
		}
	}
}
