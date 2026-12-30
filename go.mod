module confined

go 1.27

require (
	Go-CI-checks v0.0.0
	confined/init v0.0.0
)

replace confined/init => ./init

replace Go-CI-checks => ../Go-CI-checks
