module github.com/sunilmehta-si/kube-diagnose

go 1.27

// Go 1.27.5 fixes GO-2026-7038 (CVE-2026-97050) in encoding/json, which govulncheck finds reachable from reading and
// writing snapshots. It is a security release, so it is taken before the usual 14 days.
toolchain go1.27.5
