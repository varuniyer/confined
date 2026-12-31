module confined/ci

go 1.27

require (
	TOML-to-JSON v0.0.0
	confined/init v0.0.0
	signed-go-build v0.0.0
)

replace TOML-to-JSON => ../../TOML-to-JSON

replace confined/init => ../init

replace signed-go-build => ../../signed-go-build
