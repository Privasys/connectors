module github.com/Privasys/connectors/check

go 1.26.0

require github.com/Privasys/connectors/sdk v0.0.0

require enclave-os-mini/clients/go v0.0.0-00010101000000-000000000000 // indirect

// The sdk is built from this repository, beside this app, never from a
// published version: what it does is part of what this image is
// measured to do.
replace github.com/Privasys/connectors/sdk => ../sdk

// The RA-TLS client the sdk's Drive leg is built on. A replace in the sdk's
// own go.mod does not reach a module that requires it, so the same pin is
// named here; the two must agree.
replace enclave-os-mini/clients/go => github.com/Privasys/ra-tls-clients/go v0.0.0-20261211183933-d9c0c7f59f11
