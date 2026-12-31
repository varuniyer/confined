module confined

go 1.27

require Go-CI-checks v0.0.0

replace Go-CI-checks => ../Go-CI-checks

// signed-go-build's CI reads this file for the checkouts that it puts beside the repository, and generator/ imports this one.
replace TOML-to-JSON => ../TOML-to-JSON
