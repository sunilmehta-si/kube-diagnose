package diagnose

import "testing"

// TestConnectionFailuresAsClientsPrintThem reads the address and port of failed connections the way clients print
// them, also in an IPv6 or dual-stack cluster: Go brackets the address, Node does not (ECONNREFUSED ::1:6379, which a
// Node app prints when localhost resolves to ::1), and Python's requests names the host and port apart.
func TestConnectionFailuresAsClientsPrintThem(t *testing.T) {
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
		// Python's requests, through urllib3.
		{"requests.exceptions.ConnectionError: HTTPConnectionPool(host='localhost', port=6379): Max retries exceeded with url: / (Caused by NewConnectionError('<urllib3.connection.HTTPConnection object at 0x7f>: Failed to establish a new connection: [Errno 111] Connection refused'))", "localhost", 6379, "refused"},
		{"HTTPSConnectionPool(host='api.shop', port=443): Max retries exceeded with url: / (Caused by NewConnectionError('<urllib3.connection.HTTPSConnection object at 0x7f>: Failed to establish a new connection: [Errno 113] No route to host'))", "api.shop", 443, "unreachable"},
		{"  [cause]: ConnectTimeoutError: Connect Timeout Error (attempted address: 10.96.4.7:443, timeout: 10000ms)", "10.96.4.7", 443, "timed out"},
		{"HTTPConnectionPool(host='db', port=8080): Max retries exceeded with url: / (Caused by ConnectTimeoutError(<urllib3.connection.HTTPConnection object at 0x7f>, 'Connection to db timed out. (connect timeout=5)'))", "db", 8080, "timed out"},
	} {
		host, port, how, _ := connectFailure([]string{c.line})
		if host != c.host || port != c.port || how != c.how {
			t.Errorf("%q: %s %d %s; want %s %d %s", c.line, host, port, how, c.host, c.port, c.how)
		}
	}
}
