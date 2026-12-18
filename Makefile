# Hermite developer commands.

.PHONY: verify
# verify is the single gate for every change: backend gofmt +
# build + vet + golangci-lint + the full `go test ./...` (which includes the
# baseline smoke tests), and the web biome lint + typecheck + unit tests + both
# builds, plus the shell/python checks. It aggregates (--keep-going) and exits
# non-zero if any step fails. See scripts/verify.sh for flags and details.
verify:
	@bash scripts/verify.sh --full --keep-going
