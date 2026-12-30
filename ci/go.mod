module confined/ci

go 1.27

require (
	confined/init v0.0.0
	signed-go-build v0.0.0
)

replace confined/init => ../init

replace signed-go-build => ../../signed-go-build
