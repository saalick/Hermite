package enrich

import (
	"os"
	"testing"

	"github.com/hermite-sec/hermite/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
